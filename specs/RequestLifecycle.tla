-------------------------- MODULE RequestLifecycle --------------------------
(***************************************************************************)
(* Models Enkryptos removal-request lifecycle transitions, per-mailbox 24h *)
(* daily send limits, atomic EML archive counts, verification replies,     *)
(* and idempotent (uidvalidity, uid) IMAP reply ingestion.                 *)
(*                                                                         *)
(* Mirrors:                                                                *)
(*   - crates/enkryptos-core/src/models.rs (RequestStatus::can_transition_to) *)
(*   - crates/enkryptos-mail/src/lib.rs    (DispatchEngine)                *)
(*   - crates/enkryptos-mail/src/imap.rs   (ReplySyncEngine)               *)
(*   - crates/enkryptos-vault/src/db.rs    (record_dispatched_email,       *)
(*                                          record_verification_reply_email, *)
(*                                          record_received_reply)         *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
    Requests,
    DailyLimit,
    MaxAttempts,
    MaxVerifReplies,
    MaxUid,
    MaxUidValidity

VARIABLES
    status,
    attempts,
    verifSent,
    sentToday,
    sentCount,
    seenUids,
    cursorUid,
    cursorUidValidity,
    replyAppliedCount

vars == <<status, attempts, verifSent, sentToday, sentCount, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

Statuses == {
    "queued",
    "sent",
    "verification_needed",
    "in_progress",
    "removed",
    "no_record",
    "jurisdiction_restricted",
    "bounced",
    "overdue",
    "non_compliant",
    "recheck_due"
}

ReplySuggestedStatuses == {
    "verification_needed",
    "in_progress",
    "removed",
    "no_record",
    "jurisdiction_restricted",
    "bounced"
}

Uids == 1..MaxUid
UidValidities == 1..MaxUidValidity
UidKeys == UidValidities \X Uids

Max(a, b) == IF a >= b THEN a ELSE b

(* Exact edge-for-edge mirror of RequestStatus::can_transition_to (25 non-self edges + self-loop). *)
CanTransition(from, to) ==
    \/ from = to
    \/ (from = "queued"                  /\ to = "sent")
    \/ (from = "sent"                    /\ to \in {"verification_needed", "in_progress", "removed", "no_record", "jurisdiction_restricted", "bounced", "overdue"})
    \/ (from = "verification_needed"     /\ to \in {"in_progress", "removed", "overdue"})
    \/ (from = "in_progress"             /\ to \in {"verification_needed", "removed", "no_record", "jurisdiction_restricted", "overdue"})
    \/ (from = "overdue"                 /\ to \in {"sent", "in_progress", "removed", "non_compliant"})
    \/ (from = "removed"                 /\ to = "recheck_due")
    \/ (from = "no_record"               /\ to = "recheck_due")
    \/ (from = "recheck_due"             /\ to = "queued")
    \/ (from = "bounced"                 /\ to = "queued")
    \/ (from = "jurisdiction_restricted" /\ to = "queued")

TypeOK ==
    /\ status \in [Requests -> Statuses]
    /\ attempts \in [Requests -> 0..MaxAttempts]
    /\ verifSent \in [Requests -> 0..MaxVerifReplies]
    /\ sentToday \in 0..DailyLimit
    /\ sentCount \in [Requests -> 0..(MaxAttempts + MaxVerifReplies)]
    /\ seenUids \subseteq UidKeys
    /\ cursorUid \in 0..MaxUid
    /\ cursorUidValidity \in UidValidities
    /\ replyAppliedCount \in [UidKeys -> 0..1]

Init ==
    /\ status = [r \in Requests |-> "queued"]
    /\ attempts = [r \in Requests |-> 0]
    /\ verifSent = [r \in Requests |-> 0]
    /\ sentToday = 0
    /\ sentCount = [r \in Requests |-> 0]
    /\ seenUids = {}
    /\ cursorUid = 0
    /\ cursorUidValidity = 1
    /\ replyAppliedCount = [k \in UidKeys |-> 0]

(* Atomic live SMTP dispatch + SQLCipher sent_messages insert + status -> sent. *)
DispatchLive(r) ==
    /\ status[r] \in {"queued", "overdue"}
    /\ sentToday < DailyLimit
    /\ attempts[r] < MaxAttempts
    /\ status' = [status EXCEPT ![r] = "sent"]
    /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
    /\ sentCount' = [sentCount EXCEPT ![r] = @ + 1]
    /\ sentToday' = sentToday + 1
    /\ UNCHANGED <<verifSent, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

(* Atomic verification-stage reply: inserts into sent_messages without incrementing attempt_count. *)
DispatchVerificationReply(r) ==
    /\ status[r] = "verification_needed"
    /\ sentToday < DailyLimit
    /\ verifSent[r] < MaxVerifReplies
    /\ status' = [status EXCEPT ![r] = "in_progress"]
    /\ verifSent' = [verifSent EXCEPT ![r] = @ + 1]
    /\ sentCount' = [sentCount EXCEPT ![r] = @ + 1]
    /\ sentToday' = sentToday + 1
    /\ UNCHANGED <<attempts, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

(* IMAP server resets folder UIDVALIDITY; cursor resets to 0 for the new epoch. *)
UidValidityReset ==
    /\ cursorUidValidity < MaxUidValidity
    /\ cursorUidValidity' = cursorUidValidity + 1
    /\ cursorUid' = 0
    /\ UNCHANGED <<status, attempts, verifSent, sentToday, sentCount, seenUids, replyAppliedCount>>

(* Atomic record_received_reply: duplicate (uidvalidity, uid) keys are ignored. *)
IngestImapReply(r, uid, suggested) ==
    LET key == <<cursorUidValidity, uid>>
    IN
        /\ cursorUid' = Max(cursorUid, uid)
        /\ IF key \in seenUids
           THEN UNCHANGED <<status, attempts, verifSent, sentToday, sentCount, seenUids, cursorUidValidity, replyAppliedCount>>
           ELSE /\ seenUids' = seenUids \cup {key}
                /\ IF status[r] # suggested /\ CanTransition(status[r], suggested)
                   THEN /\ status' = [status EXCEPT ![r] = suggested]
                        /\ replyAppliedCount' = [replyAppliedCount EXCEPT ![key] = @ + 1]
                   ELSE UNCHANGED <<status, replyAppliedCount>>
                /\ UNCHANGED <<attempts, verifSent, sentToday, sentCount, cursorUidValidity>>

MarkOverdue(r) ==
    /\ status[r] \in {"sent", "verification_needed", "in_progress"}
    /\ status' = [status EXCEPT ![r] = "overdue"]
    /\ UNCHANGED <<attempts, verifSent, sentToday, sentCount, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

MarkNonCompliant(r) ==
    /\ status[r] = "overdue"
    /\ status' = [status EXCEPT ![r] = "non_compliant"]
    /\ UNCHANGED <<attempts, verifSent, sentToday, sentCount, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

ScheduleRecheck(r) ==
    /\ status[r] \in {"removed", "no_record"}
    /\ status' = [status EXCEPT ![r] = "recheck_due"]
    /\ UNCHANGED <<attempts, verifSent, sentToday, sentCount, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

Requeue(r) ==
    /\ status[r] \in {"recheck_due", "bounced", "jurisdiction_restricted"}
    /\ status' = [status EXCEPT ![r] = "queued"]
    /\ UNCHANGED <<attempts, verifSent, sentToday, sentCount, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

DayRollover ==
    /\ sentToday > 0
    /\ sentToday' = 0
    /\ UNCHANGED <<status, attempts, verifSent, sentCount, seenUids, cursorUid, cursorUidValidity, replyAppliedCount>>

Next ==
    \/ DayRollover
    \/ UidValidityReset
    \/ \E r \in Requests :
        \/ DispatchLive(r)
        \/ DispatchVerificationReply(r)
        \/ MarkOverdue(r)
        \/ MarkNonCompliant(r)
        \/ ScheduleRecheck(r)
        \/ Requeue(r)
        \/ \E uid \in Uids, suggested \in ReplySuggestedStatuses :
            IngestImapReply(r, uid, suggested)

Spec == Init /\ [][Next]_vars

(* Safety Invariants *)
DailyCapNeverExceeded == sentToday <= DailyLimit

ArchiveMatchesDispatches ==
    \A r \in Requests : sentCount[r] = attempts[r] + verifSent[r]

VerificationRequiresPriorSend ==
    \A r \in Requests : verifSent[r] > 0 => attempts[r] >= 1

NonQueuedRequiresPriorSend ==
    \A r \in Requests : status[r] # "queued" => attempts[r] >= 1

ImapUidAppliedAtMostOnce ==
    \A k \in UidKeys :
        /\ replyAppliedCount[k] <= 1
        /\ (replyAppliedCount[k] > 0 => k \in seenUids)

CursorCoversCurrentValidityUids ==
    \A k \in seenUids : k[1] = cursorUidValidity => k[2] <= cursorUid

(* Temporal Action Property *)
AlwaysValidTransition ==
    [][\A r \in Requests : CanTransition(status[r], status'[r])]_vars

=============================================================================
