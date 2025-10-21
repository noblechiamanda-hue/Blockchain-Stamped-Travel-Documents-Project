(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-INVALID-OWNER u101)
(define-constant ERR-INVALID-HASH u102)
(define-constant ERR-INVALID-EXPIRY u103)
(define-constant ERR-INVALID-DOC-TYPE u104)
(define-constant ERR-INVALID-COUNTRY u105)
(define-constant ERR-DOC-ALREADY-EXISTS u106)
(define-constant ERR-DOC-NOT-FOUND u107)
(define-constant ERR-INVALID-TIMESTAMP u108)
(define-constant ERR-AUTHORITY-NOT-VERIFIED u109)
(define-constant ERR-INVALID-STATUS u110)
(define-constant ERR-INVALID-UPDATE-PARAM u111)
(define-constant ERR-MAX-DOCS-EXCEEDED u112)
(define-constant ERR-INVALID-ISSUER u113)
(define-constant ERR-INVALID-LOCATION u114)
(define-constant ERR-INVALID-CURRENCY u115)
(define-constant ERR-INVALID-BIOMETRIC-HASH u116)
(define-constant ERR-INVALID-VERSION u117)
(define-constant ERR-UPDATE-NOT-ALLOWED u118)
(define-constant ERR-INVALID-GRACE-PERIOD u119)
(define-constant ERR-INVALID-MIN-EXPIRY u120)

(define-data-var next-doc-id uint u0)
(define-data-var max-docs uint u1000000)
(define-data-var issuance-fee uint u500)
(define-data-var authority-contract (optional principal) none)

(define-map documents
  uint
  {
    owner: principal,
    hash: (buff 32),
    issuance-time: uint,
    expiry: uint,
    issuer: principal,
    doc-type: (string-utf8 50),
    country: (string-utf8 100),
    status: bool,
    location: (string-utf8 100),
    currency: (string-utf8 20),
    biometric-hash: (buff 32),
    version: uint,
    grace-period: uint
  }
)

(define-map docs-by-hash
  (buff 32)
  uint)

(define-map doc-updates
  uint
  {
    update-expiry: uint,
    update-status: bool,
    update-timestamp: uint,
    updater: principal
  }
)

(define-read-only (get-document (id uint))
  (map-get? documents id)
)

(define-read-only (get-doc-updates (id uint))
  (map-get? doc-updates id)
)

(define-read-only (is-doc-issued (hash (buff 32)))
  (is-some (map-get? docs-by-hash hash))
)

(define-private (validate-owner (owner principal))
  (if (not (is-eq owner tx-sender))
    (ok true)
    (err ERR-INVALID-OWNER))
)

(define-private (validate-hash (hash (buff 32)))
  (if (is-eq (len hash) u32)
    (ok true)
    (err ERR-INVALID-HASH))
)

(define-private (validate-expiry (expiry uint))
  (if (> expiry block-height)
    (ok true)
    (err ERR-INVALID-EXPIRY))
)

(define-private (validate-doc-type (type (string-utf8 50)))
  (if (or (is-eq type u"passport") (is-eq type u"visa") (is-eq type u"boarding-pass"))
    (ok true)
    (err ERR-INVALID-DOC-TYPE))
)

(define-private (validate-country (country (string-utf8 100)))
  (if (and (> (len country) u0) (<= (len country) u100))
    (ok true)
    (err ERR-INVALID-COUNTRY))
)

(define-private (validate-timestamp (ts uint))
  (if (>= ts block-height)
    (ok true)
    (err ERR-INVALID-TIMESTAMP))
)

(define-private (validate-status (status bool))
  (ok true)
)

(define-private (validate-location (loc (string-utf8 100)))
  (if (and (> (len loc) u0) (<= (len loc) u100))
    (ok true)
    (err ERR-INVALID-LOCATION))
)

(define-private (validate-currency (cur (string-utf8 20)))
  (if (or (is-eq cur u"STX") (is-eq cur u"USD") (is-eq cur u"BTC"))
    (ok true)
    (err ERR-INVALID-CURRENCY))
)

(define-private (validate-biometric-hash (bhash (buff 32)))
  (if (is-eq (len bhash) u32)
    (ok true)
    (err ERR-INVALID-BIOMETRIC-HASH))
)

(define-private (validate-version (version uint))
  (if (> version u0)
    (ok true)
    (err ERR-INVALID-VERSION))
)

(define-private (validate-grace-period (period uint))
  (if (<= period u365)
    (ok true)
    (err ERR-INVALID-GRACE-PERIOD))
)

(define-private (validate-issuer (issuer principal))
  (if (not (is-eq issuer 'SP000000000000000000002Q6VF78))
    (ok true)
    (err ERR-INVALID-ISSUER))
)

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (try! (validate-issuer contract-principal))
    (asserts! (is-none (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set authority-contract (some contract-principal))
    (ok true)
  )
)

(define-public (set-max-docs (new-max uint))
  (begin
    (asserts! (> new-max u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-some (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set max-docs new-max)
    (ok true)
  )
)

(define-public (set-issuance-fee (new-fee uint))
  (begin
    (asserts! (>= new-fee u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-some (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set issuance-fee new-fee)
    (ok true)
  )
)

(define-public (issue-document
  (owner principal)
  (hash (buff 32))
  (expiry uint)
  (doc-type (string-utf8 50))
  (country (string-utf8 100))
  (location (string-utf8 100))
  (currency (string-utf8 20))
  (biometric-hash (buff 32))
  (version uint)
  (grace-period uint)
)
  (let (
    (next-id (var-get next-doc-id))
    (current-max (var-get max-docs))
    (authority (var-get authority-contract))
  )
    (asserts! (< next-id current-max) (err ERR-MAX-DOCS-EXCEEDED))
    (try! (validate-owner owner))
    (try! (validate-hash hash))
    (try! (validate-expiry expiry))
    (try! (validate-doc-type doc-type))
    (try! (validate-country country))
    (try! (validate-location location))
    (try! (validate-currency currency))
    (try! (validate-biometric-hash biometric-hash))
    (try! (validate-version version))
    (try! (validate-grace-period grace-period))
    (asserts! (is-none (map-get? docs-by-hash hash)) (err ERR-DOC-ALREADY-EXISTS))
    (let ((authority-recipient (unwrap! authority (err ERR-AUTHORITY-NOT-VERIFIED))))
      (try! (stx-transfer? (var-get issuance-fee) tx-sender authority-recipient))
    )
    (map-set documents next-id
      {
        owner: owner,
        hash: hash,
        issuance-time: block-height,
        expiry: expiry,
        issuer: tx-sender,
        doc-type: doc-type,
        country: country,
        status: true,
        location: location,
        currency: currency,
        biometric-hash: biometric-hash,
        version: version,
        grace-period: grace-period
      }
    )
    (map-set docs-by-hash hash next-id)
    (var-set next-doc-id (+ next-id u1))
    (print { event: "doc-issued", id: next-id })
    (ok next-id)
  )
)

(define-public (update-document
  (doc-id uint)
  (update-expiry uint)
  (update-status bool)
)
  (let ((doc (map-get? documents doc-id)))
    (match doc
      d
        (begin
          (asserts! (is-eq (get issuer d) tx-sender) (err ERR-NOT-AUTHORIZED))
          (try! (validate-expiry update-expiry))
          (try! (validate-status update-status))
          (map-set documents doc-id
            {
              owner: (get owner d),
              hash: (get hash d),
              issuance-time: (get issuance-time d),
              expiry: update-expiry,
              issuer: (get issuer d),
              doc-type: (get doc-type d),
              country: (get country d),
              status: update-status,
              location: (get location d),
              currency: (get currency d),
              biometric-hash: (get biometric-hash d),
              version: (get version d),
              grace-period: (get grace-period d)
            }
          )
          (map-set doc-updates doc-id
            {
              update-expiry: update-expiry,
              update-status: update-status,
              update-timestamp: block-height,
              updater: tx-sender
            }
          )
          (print { event: "doc-updated", id: doc-id })
          (ok true)
        )
      (err ERR-DOC-NOT-FOUND)
    )
  )
)

(define-public (get-doc-count)
  (ok (var-get next-doc-id))
)

(define-public (check-doc-existence (hash (buff 32)))
  (ok (is-doc-issued hash))
)