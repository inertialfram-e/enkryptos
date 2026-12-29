/-
  Models PII disclosure minimization and jurisdiction template selection from:
    - crates/enkryptos-core/src/models.rs (PiiField, Jurisdiction::default_template_key)
    - crates/enkryptos-templates/src/lib.rs (DisclosureStage, build_minimized_identifiers)
-/
namespace EnkryptosProofs

inductive PiiField where
  | fullName
  | email
  | state
  | city
  | postalCode
  | streetAddress
  | phone
  | listingUrl
  | birthYear
  deriving DecidableEq, Repr

inductive DisclosureStage where
  | initial
  | verification
  deriving DecidableEq, Repr

inductive Jurisdiction where
  | usNewYork
  | usCalifornia
  | usOtherState (code : String)
  | euGdpr
  | ukGdpr
  | other (code : String)
  deriving DecidableEq, Repr

structure RequiredFields where
  initial : List PiiField
  verification : List PiiField

def allowedFields (req : RequiredFields) (stage : DisclosureStage) : List PiiField :=
  match stage with
  | .initial => req.initial
  | .verification => req.initial ++ req.verification

def defaultTemplateKey (j : Jurisdiction) (isMinor : Bool) : String :=
  match j, isMinor with
  | .usNewYork, true => "ny_child_cdpa"
  | .usCalifornia, _ => "us_ccpa"
  | .euGdpr, _ => "eu_gdpr"
  | .ukGdpr, _ => "uk_gdpr"
  | _, _ => "us_universal"

theorem initial_never_discloses_verification_only
    (req : RequiredFields) (f : PiiField)
    (hNotInit : f ∉ req.initial) :
    f ∉ allowedFields req .initial := by
  exact hNotInit

theorem initial_subset_verification
    (req : RequiredFields) (f : PiiField)
    (h : f ∈ allowedFields req .initial) :
    f ∈ allowedFields req .verification := by
  exact List.mem_append_left req.verification h

theorem ny_adult_selects_us_universal :
    defaultTemplateKey .usNewYork false = "us_universal" := rfl

theorem ny_adult_never_claims_other_statute :
    defaultTemplateKey .usNewYork false ≠ "us_ccpa"
      ∧ defaultTemplateKey .usNewYork false ≠ "eu_gdpr"
      ∧ defaultTemplateKey .usNewYork false ≠ "uk_gdpr"
      ∧ defaultTemplateKey .usNewYork false ≠ "ny_child_cdpa" := by
  decide

theorem ny_minor_selects_cdpa :
    defaultTemplateKey .usNewYork true = "ny_child_cdpa" := rfl

end EnkryptosProofs
