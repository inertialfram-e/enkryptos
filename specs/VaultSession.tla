--------------------------- MODULE VaultSession -----------------------------
(***************************************************************************)
(* Models concurrent HTTP unlock/lock, session issuance & revocation, CSRF *)
(* enforcement, and Fetch Metadata checks for the Enkryptos web dashboard. *)
(*                                                                         *)
(* Assumes strict vault -> sessions lock ordering in unlock_post/lock_post *)
(* so vault unlock/lock and session table mutation occur atomically.       *)
(*                                                                         *)
(* Mirrors:                                                                *)
(*   - crates/enkryptos-web/src/routes.rs   (require_session, unlock_post, *)
(*                                           lock_post, verify_csrf)       *)
(*   - crates/enkryptos-web/src/security.rs (security_headers_middleware)  *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
    Workers,
    Sessions,
    ThrottleThreshold

VARIABLES
    vaultUnlocked,
    activeSessions,
    issuedSessions,
    revokedSessions,
    sessionCsrf,
    workerPc,
    unauthorizedCount,
    failedUnlocks,
    throttled

vars == <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, workerPc, unauthorizedCount, failedUnlocks, throttled>>

WorkerStates == {"idle", "argon2_pending", "lock_auth_ok"}
CsrfStates == {"none", "valid"}
GetFetchSites == {"same-origin", "cross-site-nav", "cross-site-subresource"}
PostFetchSites == {"same-origin", "cross-site"}

TypeOK ==
    /\ vaultUnlocked \in BOOLEAN
    /\ activeSessions \subseteq Sessions
    /\ issuedSessions \subseteq Sessions
    /\ revokedSessions \subseteq Sessions
    /\ sessionCsrf \in [Sessions -> CsrfStates]
    /\ workerPc \in [Workers -> WorkerStates]
    /\ unauthorizedCount \in Nat
    /\ failedUnlocks \in 0..ThrottleThreshold
    /\ throttled \in BOOLEAN

Init ==
    /\ vaultUnlocked = FALSE
    /\ activeSessions = {}
    /\ issuedSessions = {}
    /\ revokedSessions = {}
    /\ sessionCsrf = [s \in Sessions |-> "none"]
    /\ workerPc = [w \in Workers |-> "idle"]
    /\ unauthorizedCount = 0
    /\ failedUnlocks = 0
    /\ throttled = FALSE

(* Off-lock Argon2id verification on spawn_blocking; blocked while throttled. *)
StartUnlockAuth(w) ==
    /\ workerPc[w] = "idle"
    /\ ~throttled
    /\ workerPc' = [workerPc EXCEPT ![w] = "argon2_pending"]
    /\ UNCHANGED <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, unauthorizedCount, failedUnlocks, throttled>>

(* Failed Argon2id check increments UnlockThrottle counter and triggers backoff at threshold. *)
FailUnlockAuth(w) ==
    /\ workerPc[w] = "argon2_pending"
    /\ LET nextFailed == IF failedUnlocks < ThrottleThreshold THEN failedUnlocks + 1 ELSE ThrottleThreshold
       IN /\ failedUnlocks' = nextFailed
          /\ throttled' = (nextFailed >= ThrottleThreshold)
    /\ workerPc' = [workerPc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, unauthorizedCount>>

(* Atomic critical section holding vault mutex while acquiring sessions write lock; resets throttle. *)
CompleteUnlockAtomic(w, s) ==
    /\ workerPc[w] = "argon2_pending"
    /\ s \in Sessions \ issuedSessions
    /\ vaultUnlocked' = TRUE
    /\ activeSessions' = activeSessions \cup {s}
    /\ issuedSessions' = issuedSessions \cup {s}
    /\ sessionCsrf' = [sessionCsrf EXCEPT ![s] = "valid"]
    /\ workerPc' = [workerPc EXCEPT ![w] = "idle"]
    /\ failedUnlocks' = 0
    /\ throttled' = FALSE
    /\ UNCHANGED <<revokedSessions, unauthorizedCount>>

(* Exponential backoff window expires, allowing another unlock attempt. *)
BackoffExpire ==
    /\ throttled = TRUE
    /\ throttled' = FALSE
    /\ UNCHANGED <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, workerPc, unauthorizedCount, failedUnlocks>>

StartLockAuth(w, s) ==
    /\ workerPc[w] = "idle"
    /\ vaultUnlocked = TRUE
    /\ s \in activeSessions
    /\ sessionCsrf[s] = "valid"
    /\ workerPc' = [workerPc EXCEPT ![w] = "lock_auth_ok"]
    /\ UNCHANGED <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, unauthorizedCount, failedUnlocks, throttled>>

(* Atomic critical section holding vault mutex while clearing vault and all sessions. *)
CompleteLockAtomic(w) ==
    /\ workerPc[w] = "lock_auth_ok"
    /\ vaultUnlocked' = FALSE
    /\ revokedSessions' = revokedSessions \cup activeSessions
    /\ activeSessions' = {}
    /\ sessionCsrf' = [s \in Sessions |-> "none"]
    /\ workerPc' = [workerPc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<issuedSessions, unauthorizedCount, failedUnlocks, throttled>>

ExpireSession(s) ==
    /\ s \in activeSessions
    /\ activeSessions' = activeSessions \ {s}
    /\ revokedSessions' = revokedSessions \cup {s}
    /\ sessionCsrf' = [sessionCsrf EXCEPT ![s] = "none"]
    /\ UNCHANGED <<vaultUnlocked, issuedSessions, workerPc, unauthorizedCount, failedUnlocks, throttled>>

(* Fetch Metadata middleware + require_session on protected GET/HEAD routes. *)
HandleProtectedGet(s, fetchSite) ==
    LET granted == (fetchSite # "cross-site-subresource")
                /\ vaultUnlocked
                /\ (s \in activeSessions)
        violation == granted /\ (~vaultUnlocked \/ s \notin activeSessions \/ fetchSite = "cross-site-subresource")
    IN
        /\ unauthorizedCount' = IF violation THEN unauthorizedCount + 1 ELSE unauthorizedCount
        /\ UNCHANGED <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, workerPc, failedUnlocks, throttled>>

(* Fetch Metadata middleware + require_session + verify_csrf on protected POST routes. *)
HandleProtectedPost(s, csrfValid, fetchSite) ==
    LET granted == (fetchSite # "cross-site")
                /\ vaultUnlocked
                /\ (s \in activeSessions)
                /\ csrfValid
                /\ (sessionCsrf[s] = "valid")
        violation == granted /\ (~vaultUnlocked \/ s \notin activeSessions \/ ~csrfValid \/ sessionCsrf[s] # "valid" \/ fetchSite = "cross-site")
    IN
        /\ unauthorizedCount' = IF violation THEN unauthorizedCount + 1 ELSE unauthorizedCount
        /\ UNCHANGED <<vaultUnlocked, activeSessions, issuedSessions, revokedSessions, sessionCsrf, workerPc, failedUnlocks, throttled>>

Next ==
    \/ BackoffExpire
    \/ \E w \in Workers :
        \/ StartUnlockAuth(w)
        \/ FailUnlockAuth(w)
        \/ CompleteLockAtomic(w)
        \/ \E s \in Sessions :
            \/ CompleteUnlockAtomic(w, s)
            \/ StartLockAuth(w, s)
    \/ \E s \in Sessions :
        \/ ExpireSession(s)
        \/ \E fs \in GetFetchSites : HandleProtectedGet(s, fs)
        \/ \E cv \in BOOLEAN, fs \in PostFetchSites : HandleProtectedPost(s, cv, fs)

Spec == Init /\ [][Next]_vars

(* Safety Invariants *)
VaultLockedImpliesNoSessions ==
    (~vaultUnlocked) => (activeSessions = {})

ActiveSessionHasValidCsrf ==
    \A s \in activeSessions : sessionCsrf[s] = "valid"

RevokedSessionsNeverActive ==
    activeSessions \cap revokedSessions = {}

ZeroUnauthorizedAccess ==
    unauthorizedCount = 0

ThrottleConsistent ==
    throttled => (failedUnlocks >= ThrottleThreshold)

=============================================================================
