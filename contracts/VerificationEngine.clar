(define-constant ERR-UNAUTHORIZED-VERIFIER u200)
(define-constant ERR-DOCUMENT-NOT-FOUND u201)
(define-constant ERR-HASH-MISMATCH u202)
(define-constant ERR-DOCUMENT-EXPIRED u203)
(define-constant ERR-INVALID-DEEPFAKE-SCORE u204)
(define-constant ERR-VERIFICATION-RATE-EXCEEDED u205)
(define-constant ERR-INVALID-BIOMETRIC-HASH u206)
(define-constant ERR-ORACLE-FAILURE u207)
(define-constant ERR-VERIFIER-NOT-REGISTERED u208)
(define-constant ERR-INVALID-VERIFICATION-TYPE u209)
(define-constant ERR-MAX-VERIFIERS-EXCEEDED u210)
(define-constant ERR-INVALID-THRESHOLD u211)
(define-constant ERR-LOGGING-FAILED u212)

(define-data-var next-verifier-id uint u0)
(define-data-var max-verifiers uint u500)
(define-data-var verification-fee uint u50)
(define-data-var authority-contract (optional principal) none)
(define-data-var deepfake-threshold uint u80)
(define-data-var biometric-required bool true)
(define-data-var multi-verifier-required bool false)
(define-data-var min-multi-verifiers uint u2)

(define-map documents
  uint
  {
    owner: principal,
    hash: (buff 32),
    issuance-time: uint,
    expiry: uint,
    issuer: principal,
    status: bool,
    verification-count: uint,
    last-verified: uint
  }
)

(define-map verifiers
  uint
  {
    name: (string-utf8 50),
    role: (string-utf8 20),
    registration-time: uint,
    active: bool,
    verification-limit: uint,
    verifications-performed: uint
  }
)

(define-map verifications
  { doc-id: uint, verifier-id: uint }
  {
    timestamp: uint,
    deepfake-score: uint,
    biometric-hash: (buff 32),
    result: bool,
    verification-type: (string-utf8 20)
  }
)

(define-map verifier-logs
  uint
  (list 100 { doc-id: uint, timestamp: uint, result: bool })
)

(define-map multi-verifications
  uint
  (list 10 uint)
)

(define-read-only (get-document (id uint))
  (map-get? documents id)
)

(define-read-only (get-verifier (id uint))
  (map-get? verifiers id)
)

(define-read-only (get-verification (doc-id uint) (verifier-id uint))
  (map-get? verifications { doc-id: doc-id, verifier-id: verifier-id })
)

(define-read-only (get-verifier-log (verifier-id uint))
  (map-get? verifier-logs verifier-id)
)

(define-read-only (get-multi-verifications (doc-id uint))
  (map-get? multi-verifications doc-id)
)

(define-read-only (is-verifier-registered (name (string-utf8 50)))
  (is-some (map-get? verifiers name))
)

(define-private (validate-deepfake-score (score uint))
  (if (and (<= score u100) (>= score u0))
      (ok true)
      (err ERR-INVALID-DEEPFAKE-SCORE))
)

(define-private (validate-biometric-hash (bhash (buff 32)))
  (if (is-eq (len bhash) u32)
      (ok true)
      (err ERR-INVALID-BIOMETRIC-HASH))
)

(define-private (validate-verification-type (vtype (string-utf8 20)))
  (if (or (is-eq vtype "basic") (is-eq vtype "enhanced") (is-eq vtype "multi"))
      (ok true)
      (err ERR-INVALID-VERIFICATION-TYPE))
)

(define-private (validate-verifier-limit (limit uint))
  (if (> limit u0)
      (ok true)
      (err ERR-INVALID-THRESHOLD))
)

(define-private (check-rate-limit (verifier-id uint))
  (let ((verifier (unwrap! (map-get? verifiers verifier-id) (err ERR-VERIFIER-NOT-REGISTERED)))
        (performed (get verifications-performed verifier))
        (limit (get verification-limit verifier)))
    (if (<= performed limit)
        (ok true)
        (err ERR-VERIFICATION-RATE-EXCEEDED))
  )
)

(define-private (update-verifier-count (verifier-id uint))
  (let ((verifier (unwrap! (map-get? verifiers verifier-id) (err ERR-VERIFIER-NOT-REGISTERED))))
    (map-set verifiers verifier-id
      {
        name: (get name verifier),
        role: (get role verifier),
        registration-time: (get registration-time verifier),
        active: (get active verifier),
        verification-limit: (get verification-limit verifier),
        verifications-performed: (+ (get verifications-performed verifier) u1)
      }
    )
    (ok true)
  )
)

(define-private (log-verification (verifier-id uint) (doc-id uint) (result bool))
  (let ((current-log (default-to (list) (map-get? verifier-logs verifier-id)))
        (new-entry { doc-id: doc-id, timestamp: block-height, result: result })
        (updated-log (unwrap-panic (as-max-len? (append current-log new-entry) u100))))
    (map-set verifier-logs verifier-id updated-log)
    (ok true)
  )
)

(define-private (handle-multi-verification (doc-id uint) (verifier-id uint))
  (if (var-get multi-verifier-required)
      (let ((current-multi (default-to (list) (map-get? multi-verifications doc-id)))
            (updated-multi (unwrap-panic (as-max-len? (append current-multi verifier-id) u10))))
        (map-set multi-verifications doc-id updated-multi)
        (ok (len updated-multi))
      )
      (ok u0)
  )
)

(define-public (register-verifier
  (name (string-utf8 50))
  (role (string-utf8 20))
  (verification-limit uint)
)
  (let ((next-id (var-get next-verifier-id))
        (current-max (var-get max-verifiers)))
    (asserts! (< next-id current-max) (err ERR-MAX-VERIFIERS-EXCEEDED))
    (try! (validate-verifier-limit verification-limit))
    (asserts! (is-none (map-get? verifiers next-id)) (err ERR-UNAUTHORIZED-VERIFIER))
    (map-set verifiers next-id
      {
        name: name,
        role: role,
        registration-time: block-height,
        active: true,
        verification-limit: verification-limit,
        verifications-performed: u0
      }
    )
    (var-set next-verifier-id (+ next-id u1))
    (ok next-id)
  )
)

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (asserts! (is-none (var-get authority-contract)) (err ERR-UNAUTHORIZED-VERIFIER))
    (var-set authority-contract (some contract-principal))
    (ok true)
  )
)

(define-public (set-deepfake-threshold (new-threshold uint))
  (asserts! (is-some (var-get authority-contract)) (err ERR-UNAUTHORIZED-VERIFIER))
  (var-set deepfake-threshold new-threshold)
  (ok true)
)

(define-public (toggle-biometric-required (required bool))
  (asserts! (is-some (var-get authority-contract)) (err ERR-UNAUTHORIZED-VERIFIER))
  (var-set biometric-required required)
  (ok true)
)

(define-public (toggle-multi-verifier (required bool))
  (asserts! (is-some (var-get authority-contract)) (err ERR-UNAUTHORIZED-VERIFIER))
  (var-set multi-verifier-required required)
  (ok true)
)

(define-public (set-min-multi-verifiers (min uint))
  (asserts! (is-some (var-get authority-contract)) (err ERR-UNAUTHORIZED-VERIFIER))
  (var-set min-multi-verifiers min)
  (ok true)
)

(define-public (verify-document
  (doc-id uint)
  (provided-hash (buff 32))
  (deepfake-score uint)
  (biometric-hash (optional (buff 32)))
  (verification-type (string-utf8 20))
  (verifier-id uint)
)
  (let ((doc (unwrap! (map-get? documents doc-id) (err ERR-DOCUMENT-NOT-FOUND)))
        (verifier (unwrap! (map-get? verifiers verifier-id) (err ERR-VERIFIER-NOT-REGISTERED)))
        (actual-bio (if (is-some biometric-hash)
                        (unwrap! biometric-hash (as-max-len? (buff 0) u32))
                        (as-max-len? (buff 0) u32))))
    (try! (validate-deepfake-score deepfake-score))
    (try! (validate-verification-type verification-type))
    (try! (check-rate-limit verifier-id))
    (asserts! (get active verifier) (err ERR-UNAUTHORIZED-VERIFIER))
    (if (var-get biometric-required)
        (try! (validate-biometric-hash actual-bio))
        (ok true)
    )
    (let ((hash-match (is-eq (get hash doc) provided-hash))
          (not-expired (> (get expiry doc) block-height))
          (score-valid (<= deepfake-score (var-get deepfake-threshold)))
          (valid-doc (and (get status doc) hash-match not-expired score-valid)))
      (if valid-doc
          (begin
            (try! (update-verifier-count verifier-id))
            (map-set verifications { doc-id: doc-id, verifier-id: verifier-id }
              {
                timestamp: block-height,
                deepfake-score: deepfake-score,
                biometric-hash: actual-bio,
                result: true,
                verification-type: verification-type
              }
            )
            (try! (log-verification verifier-id doc-id true))
            (let ((multi-count (try! (handle-multi-verification doc-id verifier-id))))
              (if (and (var-get multi-verifier-required) (>= multi-count (var-get min-multi-verifiers)))
                  (begin
                    (map-set documents doc-id
                      (merge doc { last-verified: block-height, verification-count: (+ (get verification-count doc) u1) })
                    )
                    (ok { result: true, multi: true })
                  )
                  (ok { result: true, multi: false })
              )
            )
          )
          (begin
            (try! (log-verification verifier-id doc-id false))
            (if (not hash-match)
                (err ERR-HASH-MISMATCH)
                (if (not not-expired)
                    (err ERR-DOCUMENT-EXPIRED)
                    (if (not score-valid)
                        (err ERR-INVALID-DEEPFAKE-SCORE)
                        (err u999)
                    )
                )
            )
          )
      )
    )
  )
)

(define-public (get-verification-count (doc-id uint))
  (ok (get verification-count (unwrap! (map-get? documents doc-id) (tuple {}))))
)

(define-public (reset-verifier-count (verifier-id uint))
  (let ((verifier (unwrap! (map-get? verifiers verifier-id) (err ERR-VERIFIER-NOT-REGISTERED))))
    (asserts! (is-eq tx-sender (get name verifier)) (err ERR-UNAUTHORIZED-VERIFIER))
    (map-set verifiers verifier-id
      (merge verifier { verifications-performed: u0 })
    )
    (ok true)
  )
)