(define-constant ERR-UNAUTHORIZED u400)
(define-constant ERR-DOC-NOT-FOUND u401)
(define-constant ERR-ALREADY-REVOKED u402)
(define-constant ERR-INVALID-REASON u403)
(define-constant ERR-INVALID-DOC-ID u404)
(define-constant ERR-REVOKER-NOT-ISSUER u405)
(define-constant ERR-BATCH-EMPTY u406)
(define-constant ERR-BATCH-FAIL u407)
(define-constant ERR-ROLE-NOT-SET u408)
(define-constant ERR-MAX-REASONS u409)

(define-data-var revocation-fee uint u500)
(define-data-var admin principal tx-sender)
(define-data-var max-revocation-reasons uint u5)

(define-map revocations
  uint
  {
    doc-id: uint,
    reason: (string-ascii 256),
    revocation-time: uint,
    revoker: principal,
    status: bool
  }
)

(define-map revocation-history
  {doc-id: uint, seq: uint}
  {
    reason: (string-ascii 256),
    time: uint,
    revoker: principal
  }
)

(define-map doc-issuers
  uint
  principal
)

(define-map revoker-roles
  principal
  (list 10 principal)
)

(define-map revoked-count
  principal
  uint
)

(define-private (validate-doc-id (doc-id uint))
  (if (> doc-id u0)
      (ok true)
      (err ERR-INVALID-DOC-ID))
)

(define-private (validate-reason (reason (string-ascii 256)))
  (if (and (> (len reason) u0) (<= (len reason) u256))
      (ok true)
      (err ERR-INVALID-REASON))
)

(define-private (get-issuer (doc-id uint))
  (map-get? doc-issuers doc-id)
)

(define-private (is-revoker-authorized (doc-id uint) (revoker principal))
  (let (
        (issuer (unwrap! (get-issuer doc-id) (err ERR-DOC-NOT-FOUND)))
        (roles (map-get? revoker-roles revoker))
      )
    (or (is-eq revoker issuer)
        (is-some (as-max-len? (filter is-eq roles issuer) u1)))
  )
)

(define-private (record-history (doc-id uint) (reason (string-ascii 256)) (revoker principal))
  (let (
        (current-count (default-to u0 (map-get? revoked-count revoker)))
        (next-seq (+ current-count u1))
      )
    (map-set revocation-history {doc-id: doc-id, seq: next-seq}
      {reason: reason, time: block-height, revoker: revoker})
    (map-set revoked-count revoker next-seq)
    (ok true)
  )
)

(define-private (update-revocation-status (doc-id uint) (active bool))
  (let ((rev (map-get? revocations doc-id)))
    (match rev
      r
        (begin
          (map-set revocations doc-id
            {doc-id: (get doc-id r), reason: (get reason r), revocation-time: (get revocation-time r),
             revoker: (get revoker r), status: active})
          (ok true))
      (err ERR-DOC-NOT-FOUND))
  )
)

(define-public (set-admin (new-admin principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (var-set admin new-admin)
    (ok true))
)

(define-public (set-revocation-fee (fee uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (asserts! (>= fee u0) (err ERR-INVALID-REASON))
    (var-set revocation-fee fee)
    (ok true))
)

(define-public (set-max-reasons (max uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (asserts! (<= max u10) (err ERR-MAX-REASONS))
    (var-set max-revocation-reasons max)
    (ok true))
)

(define-public (add-revoker-role (revoker principal) (issuer principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (let ((current-roles (default-to (list) (map-get? revoker-roles revoker))))
      (asserts! (< (length current-roles) (var-get max-revocation-reasons)) (err ERR-MAX-REASONS))
      (let ((updated-roles (unwrap! (as-max-len? (append current-roles issuer) u10) (err ERR-MAX-REASONS))))
        (map-set revoker-roles revoker updated-roles)
        (ok true)))
  )
)

(define-public (remove-revoker-role (revoker principal) (issuer principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (let ((current-roles (unwrap! (map-get? revoker-roles revoker) (list))))
      (let ((filtered-roles (filter (lambda (p) (not (is-eq p issuer))) current-roles)))
        (map-set revoker-roles revoker filtered-roles)
        (ok true)))
  )
)

(define-public (register-issuer (doc-id uint) (issuer principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (try! (validate-doc-id doc-id))
    (map-set doc-issuers doc-id issuer)
    (ok true))
)

(define-public (revoke-document (doc-id uint) (reason (string-ascii 256)))
  (let (
        (rev (map-get? revocations doc-id))
      )
    (try! (validate-doc-id doc-id))
    (try! (validate-reason reason))
    (asserts! (is-none rev) (err ERR-ALREADY-REVOKED))
    (asserts! (is-revoker-authorized doc-id tx-sender) (err ERR-REVOKER-NOT-ISSUER))
    (try! (stx-transfer? (var-get revocation-fee) tx-sender (var-get admin)))
    (map-set revocations doc-id
      {doc-id: doc-id, reason: reason, revocation-time: block-height, revoker: tx-sender, status: true})
    (try! (record-history doc-id reason tx-sender))
    (print {event: "document-revoked", doc-id: doc-id, reason: reason})
    (ok true))
)

(define-public (batch-revoke-documents (doc-ids (list 20 uint)) (reasons (list 20 (string-ascii 256))))
  (begin
    (asserts! (> (len doc-ids) u0) (err ERR-BATCH-EMPTY))
    (asserts! (is-eq (len doc-ids) (len reasons)) (err ERR-BATCH-FAIL))
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (fold
      (lambda (idx result)
        (if (is-err result)
            result
            (let (
                  (doc-id (unwrap! (element-at? doc-ids idx) (err ERR-BATCH-FAIL)))
                  (reason (unwrap! (element-at? reasons idx) (err ERR-BATCH-FAIL)))
                )
              (match (revoke-document-internal doc-id reason)
                success (ok (+ idx u1))
                error error))))
      u0
      (ok u0))
  )
)

(define-private (revoke-document-internal (doc-id uint) (reason (string-ascii 256)))
  (let (
        (rev (map-get? revocations doc-id))
      )
    (try! (validate-reason reason))
    (asserts! (is-none rev) (err ERR-ALREADY-REVOKED))
    (map-set revocations doc-id
      {doc-id: doc-id, reason: reason, revocation-time: block-height, revoker: tx-sender, status: true})
    (try! (record-history doc-id reason tx-sender))
    (ok true))
)

(define-public (undo-revocation (doc-id uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-UNAUTHORIZED))
    (try! (validate-doc-id doc-id))
    (let ((rev (map-get? revocations doc-id)))
      (match rev
        r (if (get status r)
              (begin
                (try! (update-revocation-status doc-id false))
                (print {event: "revocation-undone", doc-id: doc-id})
                (ok true))
              (err ERR-DOC-NOT-FOUND))
        (err ERR-DOC-NOT-FOUND)))
  )
)

(define-read-only (is-revoked (doc-id uint))
  (match (map-get? revocations doc-id)
    some-rev (get status some-rev)
    false))

(define-read-only (get-revocation-details (doc-id uint))
  (map-get? revocations doc-id))

(define-read-only (get-revocation-history (doc-id uint))
  (let (
        (revoker-count (default-to u0 (map-get? revoked-count tx-sender)))
        (history (fold
                   (lambda (seq acc)
                     (match (map-get? revocation-history {doc-id: doc-id, seq: seq})
                       some-entry (append acc some-entry)
                       acc))
                   (list)
                   (range u1 (+ revoker-count u1))))
      )
    (ok history)))

(define-read-only (get-revoker-roles (revoker principal))
  (map-get? revoker-roles revoker))

(define-read-only (get-revoked-count (revoker principal))
  (default-to u0 (map-get? revoked-count revoker)))