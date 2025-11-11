;; Seclipse-repository-framework
;; ========================================
;; CONSTANTS - ERROR RESPONSES
;; ========================================

(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_FORMAT (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_SOURCE (err u406))
(define-constant ERR_FORBIDDEN (err u407))
(define-constant ERR_NO_ACCESS (err u408))
(define-constant ERR_BAD_TOKEN (err u409))
(define-constant ERR_PRINCIPAL_ERROR (err u410))
(define-constant ERR_ALREADY_WATCHING (err u411))
(define-constant ERR_NOT_WATCHING (err u412))

;; Contract owner principal
(define-constant ADMIN_PRINCIPAL tx-sender)

;; ========================================
;; DATA VARIABLES
;; ========================================

(define-data-var registry-counter uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map debris-entries
  { entry-id: uint }
  {
    entry-title: (string-ascii 64),
    owner-principal: principal,
    weight-value: uint,
    registration-block: uint,
    origin-designation: (string-ascii 32),
    supplemental-info: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map observer-registry
  { observer-principal: principal, observed-entry: uint }
  {
    watch-start-block: uint,
    watch-last-modified: uint
  }
)

(define-map authorization-records
  { entry-id: uint, authorized-principal: principal }
  {
    access-enabled: bool,
    authorization-issuer: principal,
    authorization-block: uint
  }
)


(define-public (modify-registry-entry (entry-id uint) (title-string (string-ascii 64)) (weight-amount uint) 
                                      (source-string (string-ascii 32)) (info-string (string-ascii 128)) 
                                      (tag-list (list 10 (string-ascii 32))))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal entry-details) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len title-string) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len title-string) u65) ERR_INVALID_FORMAT)
    (asserts! (> weight-amount u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< weight-amount u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len source-string) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len source-string) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len info-string) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len info-string) u129) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection tag-list) ERR_INVALID_FORMAT)

    (map-set debris-entries
      { entry-id: entry-id }
      (merge entry-details { 
        entry-title: title-string, 
        weight-value: weight-amount, 
        origin-designation: source-string, 
        supplemental-info: info-string, 
        tag-collection: tag-list 
      })
    )
    (ok true)
  )
)

(define-public (remove-registry-entry (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal entry-details) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete debris-entries { entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - VERIFICATION OPERATIONS
;; ========================================

(define-public (authenticate-with-token (entry-id uint) (token-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
      (auth-details (unwrap! (map-get? authorization-records { entry-id: entry-id, authorized-principal: tx-sender }) ERR_NO_ACCESS))
      (hash-result (+ entry-id block-height (get weight-value entry-details)))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (verify-access-granted entry-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len operation-label) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len operation-label) u33) ERR_INVALID_FORMAT)
    (asserts! (> token-value u0) ERR_BAD_TOKEN)

    (asserts! (is-eq (mod hash-result u1000) (mod token-value u1000)) ERR_BAD_TOKEN)

    (map-set authorization-records
      { entry-id: entry-id, authorized-principal: tx-sender }
      (merge auth-details { authorization-block: block-height })
    )

    (ok hash-result)
  )
)

(define-public (record-activity-log (entry-id uint) (activity-label (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (verify-access-granted entry-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len activity-label) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len activity-label) u33) ERR_INVALID_FORMAT)
    (asserts! (> (len activity-details) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len activity-details) u97) ERR_INVALID_FORMAT)

    (map-set authorization-records
      { entry-id: entry-id, authorized-principal: tx-sender }
      { 
        access-enabled: true,
        authorization-issuer: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-entry-consistency (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
      (owner-auth (map-get? authorization-records { entry-id: entry-id, authorized-principal: (get owner-principal entry-details) }))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership entry-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-auth) ERR_NO_ACCESS)
    (asserts! (and (> (len (get entry-title entry-details)) u0) (< (len (get entry-title entry-details)) u65)) ERR_INVALID_FORMAT)
    (asserts! (and (> (get weight-value entry-details) u0) (< (get weight-value entry-details) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get origin-designation entry-details)) u0) (< (len (get origin-designation entry-details)) u33)) ERR_INVALID_SOURCE)
    (asserts! (and (> (len (get supplemental-info entry-details)) u0) (< (len (get supplemental-info entry-details)) u129)) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection (get tag-collection entry-details)) ERR_INVALID_FORMAT)

    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ADMINISTRATIVE POWERS
;; ========================================

(define-public (force-ownership-change (entry-id uint) (replacement-owner principal) (justification-text (string-ascii 64)))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender ADMIN_PRINCIPAL) ERR_NOT_AUTHORIZED)
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (validate-principal-address replacement-owner) ERR_PRINCIPAL_ERROR)
    (asserts! (> (len justification-text) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len justification-text) u65) ERR_INVALID_FORMAT)
    (asserts! (not (is-eq replacement-owner (get owner-principal entry-details))) ERR_BAD_TOKEN)

    (map-set debris-entries
      { entry-id: entry-id }
      (merge entry-details { owner-principal: replacement-owner })
    )

    (map-set authorization-records
      { entry-id: entry-id, authorized-principal: replacement-owner }
      {
        access-enabled: true,
        authorization-issuer: ADMIN_PRINCIPAL,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (reset-all-authorizations (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership entry-id tx-sender) ERR_NOT_AUTHORIZED)

    (map-set authorization-records
      { entry-id: entry-id, authorized-principal: tx-sender }
      { 
        access-enabled: true,
        authorization-issuer: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; READ-ONLY FUNCTIONS - QUERY OPERATIONS
;; ========================================

(define-read-only (query-watch-state (entry-id uint))
  (ok (check-if-watching entry-id tx-sender))
)

(define-read-only (query-access-status (entry-id uint) (principal-to-check principal))
  (ok (verify-access-granted entry-id principal-to-check))
)

;; ========================================
;; PRIVATE VALIDATION HELPERS
;; ========================================

(define-private (validate-single-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag tag-list)) (len tag-list))
  )
)

;; ========================================
;; PRIVATE QUERY HELPERS
;; ========================================

(define-private (entry-exists-check (entry-id uint))
  (is-some (map-get? debris-entries { entry-id: entry-id }))
)

(define-private (confirm-ownership (entry-id uint) (principal-to-verify principal))
  (match (map-get? debris-entries { entry-id: entry-id })
    entry-details (is-eq (get owner-principal entry-details) principal-to-verify)
    false
  )
)

(define-private (validate-principal-address (address-to-check principal))
  (not (is-eq address-to-check 'ST000000000000000000002AMW42H))
)

(define-private (verify-access-granted (entry-id uint) (principal-to-verify principal))
  (match (map-get? authorization-records { entry-id: entry-id, authorized-principal: principal-to-verify })
    auth-details (get access-enabled auth-details)
    false
  )
)

(define-private (check-if-watching (entry-id uint) (principal-to-check principal))
  (is-some (map-get? observer-registry { observer-principal: principal-to-check, observed-entry: entry-id }))
)

(define-private (retrieve-weight-value (entry-id uint))
  (default-to u0 
    (get weight-value 
      (map-get? debris-entries { entry-id: entry-id })
    )
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - WATCH LIST MANAGEMENT
;; ========================================

(define-public (register-watch (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (verify-access-granted entry-id tx-sender) ERR_NO_ACCESS)
    (asserts! (not (check-if-watching entry-id tx-sender)) ERR_ALREADY_WATCHING)

    (map-insert observer-registry
      { observer-principal: tx-sender, observed-entry: entry-id }
      {
        watch-start-block: block-height,
        watch-last-modified: block-height
      }
    )
    (ok true)
  )
)

(define-public (unregister-watch (entry-id uint))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (check-if-watching entry-id tx-sender) ERR_NOT_WATCHING)

    (map-delete observer-registry { observer-principal: tx-sender, observed-entry: entry-id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - AUTHORIZATION CONTROL
;; ========================================

(define-public (authorize-viewer (entry-id uint) (target-principal principal))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_BAD_TOKEN)

    (map-set authorization-records
      { entry-id: entry-id, authorized-principal: target-principal }
      { 
        access-enabled: true,
        authorization-issuer: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (deauthorize-viewer (entry-id uint) (target-principal principal))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
      (auth-details (unwrap! (map-get? authorization-records { entry-id: entry-id, authorized-principal: target-principal }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_BAD_TOKEN)

    (map-delete authorization-records { entry-id: entry-id, authorized-principal: target-principal })

    (if (check-if-watching entry-id target-principal)
      (map-delete observer-registry { observer-principal: target-principal, observed-entry: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - OWNERSHIP OPERATIONS
;; ========================================

(define-public (reassign-ownership (entry-id uint) (successor-principal principal))
  (let
    (
      (entry-details (unwrap! (map-get? debris-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_BAD_TOKEN)
    (asserts! (validate-principal-address successor-principal) ERR_PRINCIPAL_ERROR)

    (map-set debris-entries
      { entry-id: entry-id }
      (merge entry-details { owner-principal: successor-principal })
    )

    (map-set authorization-records
      { entry-id: entry-id, authorized-principal: successor-principal }
      {
        access-enabled: true,
        authorization-issuer: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ENTRY LIFECYCLE
;; ========================================

(define-public (create-registry-entry (title-string (string-ascii 64)) (weight-amount uint) (source-string (string-ascii 32)) 
                                   (info-string (string-ascii 128)) (tag-list (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get registry-counter) u1))
    )
    (asserts! (> (len title-string) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len title-string) u65) ERR_INVALID_FORMAT)
    (asserts! (> weight-amount u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< weight-amount u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len source-string) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len source-string) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len info-string) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len info-string) u129) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection tag-list) ERR_INVALID_FORMAT)

    (map-insert debris-entries
      { entry-id: next-id }
      {
        entry-title: title-string,
        owner-principal: tx-sender,
        weight-value: weight-amount,
        registration-block: block-height,
        origin-designation: source-string,
        supplemental-info: info-string,
        tag-collection: tag-list
      }
    )

    (map-insert authorization-records
      { entry-id: next-id, authorized-principal: tx-sender }
      { 
        access-enabled: true,
        authorization-issuer: tx-sender,
        authorization-block: block-height
      }
    )

    (var-set registry-counter next-id)
    (ok next-id)
  )
)


