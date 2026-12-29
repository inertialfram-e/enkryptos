/-
  Models RequestStatus and can_transition_to edge-for-edge from:
    - crates/enkryptos-core/src/models.rs (RequestStatus::can_transition_to)
-/
namespace EnkryptosProofs

inductive RequestStatus where
  | queued
  | sent
  | verificationNeeded
  | inProgress
  | removed
  | noRecord
  | jurisdictionRestricted
  | bounced
  | overdue
  | nonCompliant
  | recheckDue
  deriving DecidableEq, Repr

def canTransition (fromSt toSt : RequestStatus) : Bool :=
  if fromSt == toSt then
    true
  else
    match fromSt, toSt with
    | .queued, .sent => true
    | .sent, .verificationNeeded => true
    | .sent, .inProgress => true
    | .sent, .removed => true
    | .sent, .noRecord => true
    | .sent, .jurisdictionRestricted => true
    | .sent, .bounced => true
    | .sent, .overdue => true
    | .verificationNeeded, .inProgress => true
    | .verificationNeeded, .removed => true
    | .verificationNeeded, .overdue => true
    | .inProgress, .verificationNeeded => true
    | .inProgress, .removed => true
    | .inProgress, .noRecord => true
    | .inProgress, .jurisdictionRestricted => true
    | .inProgress, .overdue => true
    | .overdue, .sent => true
    | .overdue, .inProgress => true
    | .overdue, .removed => true
    | .overdue, .nonCompliant => true
    | .removed, .recheckDue => true
    | .noRecord, .recheckDue => true
    | .recheckDue, .queued => true
    | .bounced, .queued => true
    | .jurisdictionRestricted, .queued => true
    | _, _ => false

theorem canTransition_refl (s : RequestStatus) : canTransition s s = true := by
  cases s <;> rfl

theorem queued_cannot_skip_to_removed : canTransition .queued .removed = false := rfl

theorem queued_only_exits_to_sent (toSt : RequestStatus) (hNe : toSt ≠ .queued) :
    canTransition .queued toSt = true → toSt = .sent := by
  cases toSt <;> simp [canTransition] at hNe ⊢

theorem nonCompliant_is_absorbing (toSt : RequestStatus) :
    canTransition .nonCompliant toSt = true → toSt = .nonCompliant := by
  cases toSt <;> simp [canTransition]

theorem removed_recheck_requeue_path :
    canTransition .removed .recheckDue = true
      ∧ canTransition .recheckDue .queued = true := ⟨rfl, rfl⟩

end EnkryptosProofs
