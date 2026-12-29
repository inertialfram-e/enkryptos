-------------------------- MODULE RequestLifecycle --------------------------
(***************************************************************************)
(* Models Enkryptos removal-request lifecycle transitions, per-mailbox 24h *)
(* daily send limits, atomic EML archive counts, and idempotent IMAP UID   *)
(* reply ingestion.                                                        *)
(*                                                                         *)
(* Mirrors:                                                                *)
(*   - crates/enkryptos-core/src/models.rs (RequestStatus::can_transition_to) *)
(*   - crates/enkryptos-mail/src/lib.rs    (DispatchEngine)                *)
(*   - crates/enkryptos-mail/src/imap.rs   (ReplySyncEngine)               *)
(*   - crates/enkryptos-vault/src/db.rs    (record_dispatched_email,       *)
(*                                          record_received_reply)         *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
    Requests,
    DailyLimit,
    MaxAttempts,
    MaxUid

VARIABLES
    status,
    attempts,
    sentToday,
    sentCount,
    seenUids,
    cursorUid,
    replyAppliedCount

vars == <<status, attempts, sentToday, sentCount, seenUids, cursorUid, replyAppliedCount>>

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
    /\ sentToday \in 0..DailyLimit
    /\ sentCount \in [Requests -> 0..MaxAttempts]
    /\ seenUids \subseteq Uids
    /\ cursorUid \in 0..MaxUid
    /\ replyAppliedCount \in [Uids -> 0..1]

Init ==
    /\ status = [r \in Requests |-> "queued"]
    /\ attempts = [r \in Requests |-> 0]
    /\ sentToday = 0
    /\ sentCount = [r \in Requests |-> 0]
    /\ seenUids = {}
    /\ cursorUid = 0
    /\ replyAppliedCount = [u \in Uids |-> 0]

(* Atomic live SMTP dispatch + SQLCipher sent_messages insert + status -> sent. *)
DispatchLive(r) ==
    /\ status[r] \in {"queued", "overdue"}
    /\ sentToday < DailyLimit
    /\ attempts[r] < MaxAttempts
    /\ status' = [status EXCEPT ![r] = "sent"]
    /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
    /\ sentCount' = [sentCount EXCEPT ![r] = @ + 1]
    /\ sentToday' = sentToday + 1
    /\ UNCHANGED <<seenUids, cursorUid, replyAppliedCount>>

(* Atomic record_received_reply: duplicate IMAP UIDs are ignored after INSERT OR IGNORE. *)
IngestImapReply(r, uid, suggested) ==
    /\ cursorUid' = Max(cursorUid, uid)
    /\ IF uid \in seenUids
       THEN UNCHANGED <<status, attempts, sentToday, sentCount, seenUids, replyAppliedCount>>
       ELSE /\ seenUids' = seenUids \cup {uid}
            /\ IF status[r] # suggested /\ CanTransition(status[r], suggested)
               THEN /\ status' = [status EXCEPT ![r] = suggested]
                    /\ replyAppliedCount' = [replyAppliedCount EXCEPT ![uid] = @ + 1]
               ELSE UNCHANGED <<status, replyAppliedCount>>
            /\ UNCHANGED <<attempts, sentToday, sentCount>>

MarkOverdue(r) ==
    /\ status[r] \in {"sent", "verification_needed", "in_progress"}
    /\ status' = [status EXCEPT ![r] = "overdue"]
    /\ UNCHANGED <<attempts, sentToday, sentCount, seenUids, cursorUid, replyAppliedCount>>

MarkNonCompliant(r) ==
    /\ status[r] = "overdue"
    /\ status' = [status EXCEPT ![r] = "non_compliant"]
    /\ UNCHANGED <<attempts, sentToday, sentCount, seenUids, cursorUid, replyAppliedCount>>

ScheduleRecheck(r) ==
    /\ status[r] \in {"removed", "no_record"}
    /\ status' = [status EXCEPT ![r] = "recheck_due"]
    /\ UNCHANGED <<attempts, sentToday, sentCount, seenUids, cursorUid, replyAppliedCount>>

Requeue(r) ==
    /\ status[r] \in {"recheck_due", "bounced", "jurisdiction_restricted"}
    /\ status' = [status EXCEPT ![r] = "queued"]
    /\ UNCHANGED <<attempts, sentToday, sentCount, seenUids, cursorUid, replyAppliedCount>>

DayRollover ==
    /\ sentToday > 0
    /\ sentToday' = 0
    /\ UNCHANGED <<status, attempts, sentCount, seenUids, cursorUid, replyAppliedCount>>

Next ==
    \/ DayRollover
    \/ \E r \in Requests :
        \/ DispatchLive(r)
        \/ MarkOverdue(r)
        \/ MarkNonCompliant(r)
        \/ ScheduleRecheck(r)
        \/ Requeue(r)
        \/ \E uid \in Uids, suggested \in ReplySuggestedStatuses :
            IngestImapReply(r, uid, suggested)

Spec == Init /\ [][Next]_vars

(* Safety Invariants *)
DailyCapNeverExceeded == sentToday <= DailyLimit

AttemptsMatchSentArchive ==
    \A r \in Requests : attempts[r] = sentCount[r]

NonQueuedRequiresPriorSend ==
    \A r \in Requests : status[r] # "queued" => attempts[r] >= 1

ImapUidAppliedAtMostOnce ==
    \A u \in Uids :
        /\ replyAppliedCount[u] <= 1
        /\ (replyAppliedCount[u] > 0 => u \in seenUids)

CursorCoversSeenUids ==
    \A u \in seenUids : u <= cursorUid

(* Temporal Action Property *)
AlwaysValidTransition ==
    [][\A r \in Requests : CanTransition(status[r], status'[r])]_vars

=============================================================================
