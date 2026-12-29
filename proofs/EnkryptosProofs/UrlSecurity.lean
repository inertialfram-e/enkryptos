/-
  Models trimmed URL and relative redirect validation over List Char from:
    - crates/enkryptos-web/src/security.rs (safe_http_url, safe_relative_path)
-/
namespace EnkryptosProofs

def isAsciiWsOrCtrl (c : Char) : Bool :=
  c.toNat ≤ 0x20 || c.toNat == 0x7f

def isSafeHttpUrl (cs : List Char) : Bool :=
  (("https://".toList.isPrefixOf cs) || ("http://".toList.isPrefixOf cs))
    && !cs.any isAsciiWsOrCtrl

def isSafeRelativePath (cs : List Char) : Bool :=
  ("/".toList.isPrefixOf cs)
    && !("//".toList.isPrefixOf cs)
    && !cs.contains '\\'
    && !cs.any (fun c => c.toNat < 0x20 || c.toNat == 0x7f)

theorem safeHttpUrl_rejects_javascript (rest : List Char) :
    isSafeHttpUrl ("javascript:".toList ++ rest) = false := by
  simp [isSafeHttpUrl, List.isPrefixOf]

theorem safeHttpUrl_rejects_data (rest : List Char) :
    isSafeHttpUrl ("data:".toList ++ rest) = false := by
  simp [isSafeHttpUrl, List.isPrefixOf]

theorem safeHttpUrl_rejects_vbscript (rest : List Char) :
    isSafeHttpUrl ("vbscript:".toList ++ rest) = false := by
  simp [isSafeHttpUrl, List.isPrefixOf]

theorem safeRelativePath_rejects_protocol_relative (rest : List Char) :
    isSafeRelativePath ("//".toList ++ rest) = false := by
  simp [isSafeRelativePath, List.isPrefixOf]

theorem safeRelativePath_rejects_external_https (rest : List Char) :
    isSafeRelativePath ("https://".toList ++ rest) = false := by
  simp [isSafeRelativePath, List.isPrefixOf]

theorem safeRelativePath_rejects_backslash (a b : List Char) :
    isSafeRelativePath (a ++ ['\\'] ++ b) = false := by
  simp [isSafeRelativePath]

end EnkryptosProofs
