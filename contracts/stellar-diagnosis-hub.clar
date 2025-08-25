;; Stellar Diagnosis Hub Medical Records Management System
;;
;; This contract manages secure storage and retrieval of medical diagnostic records
;; with comprehensive access control and metadata tracking capabilities

;; Core system administrator designation
(define-constant hub-controller tx-sender)

;; System operation result codes for error handling
(define-constant ERR_RECORD_NOT_EXISTS (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402)) 
(define-constant ERR_INVALID_RECORD_SIZE (err u403))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u404))
(define-constant ERR_UNKNOWN_PRACTITIONER (err u405))
(define-constant ERR_ADMIN_ONLY_OPERATION (err u406))
(define-constant ERR_MALFORMED_IDENTIFIER (err u407))
(define-constant ERR_INVALID_TAG_FORMAT (err u408))
(define-constant ERR_ACCESS_DENIED (err u409))

;; Global tracking variable for medical record sequence
(define-data-var total-records-indexed uint u0)

;; Central repository for medical diagnostic information
(define-map medical-records-vault
  { record-sequence-id: uint }
  {
    patient-code: (string-ascii 64),
    attending-practitioner: principal,
    record-byte-size: uint,
    creation-block: uint,
    diagnostic-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access permission matrix for record viewing rights
(define-map record-access-permissions
  { record-sequence-id: uint, accessor-principal: principal }
  { has-access-rights: bool }
)

;; Internal validation function for classification tag structure
(define-private (is-valid-tag-structure (tag-element (string-ascii 32)))
  (and 
    (> (len tag-element) u0)
    (< (len tag-element) u33)
  )
)

;; Comprehensive validation for tag collection integrity
(define-private (validate-tags-collection (tags-array (list 10 (string-ascii 32))))
  (and
    (> (len tags-array) u0)
    (<= (len tags-array) u10)
    (is-eq (len (filter is-valid-tag-structure tags-array)) (len tags-array))
  )
)

;; Helper function to verify record existence in vault
(define-private (record-exists-in-vault? (sequence-id uint))
  (is-some (map-get? medical-records-vault { record-sequence-id: sequence-id }))
)

;; Authorization check for practitioner record ownership
(define-private (verify-practitioner-ownership? (sequence-id uint) (practitioner principal))
  (match (map-get? medical-records-vault { record-sequence-id: sequence-id })
    record-data (is-eq (get attending-practitioner record-data) practitioner)
    false
  )
)

;; Utility function to extract record size information
(define-private (get-record-size-data (sequence-id uint))
  (default-to u0
    (get record-byte-size
      (map-get? medical-records-vault { record-sequence-id: sequence-id })
    )
  )
)

;; Primary function to create new medical record entry
(define-public (create-medical-record
  (patient-code (string-ascii 64))
  (record-byte-size uint) 
  (diagnostic-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-records-indexed) u1))
    )
    ;; Validate all input parameters before processing
    (asserts! (> (len patient-code) u0) ERR_MALFORMED_IDENTIFIER)
    (asserts! (< (len patient-code) u65) ERR_MALFORMED_IDENTIFIER)
    (asserts! (> record-byte-size u0) ERR_INVALID_RECORD_SIZE)
    (asserts! (< record-byte-size u1000000000) ERR_INVALID_RECORD_SIZE)
    (asserts! (> (len diagnostic-notes) u0) ERR_MALFORMED_IDENTIFIER)
    (asserts! (< (len diagnostic-notes) u129) ERR_MALFORMED_IDENTIFIER)
    (asserts! (validate-tags-collection classification-tags) ERR_INVALID_TAG_FORMAT)

    ;; Store new medical record in vault
    (map-insert medical-records-vault
      { record-sequence-id: new-record-id }
      {
        patient-code: patient-code,
        attending-practitioner: tx-sender,
        record-byte-size: record-byte-size,
        creation-block: block-height,
        diagnostic-notes: diagnostic-notes,
        classification-tags: classification-tags
      }
    )

    ;; Grant initial access rights to creating practitioner
    (map-insert record-access-permissions
      { record-sequence-id: new-record-id, accessor-principal: tx-sender }
      { has-access-rights: true }
    )

    ;; Update global record counter
    (var-set total-records-indexed new-record-id)
    (ok new-record-id)
  )
)

;; Function to transfer record ownership to different practitioner
(define-public (transfer-record-ownership (sequence-id uint) (new-practitioner principal))
  (let
    (
      (current-record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    ;; Verify record exists and caller has authority
    (asserts! (record-exists-in-vault? sequence-id) ERR_RECORD_NOT_EXISTS)
    (asserts! (is-eq (get attending-practitioner current-record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update practitioner assignment in record
    (map-set medical-records-vault
      { record-sequence-id: sequence-id }
      (merge current-record-data { attending-practitioner: new-practitioner })
    )
    (ok true)
  )
)

;; Read-only function to get record classification tags
(define-public (get-record-tags (sequence-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    (ok (get classification-tags record-data))
  )
)

;; Read-only function to retrieve attending practitioner information
(define-public (get-attending-practitioner (sequence-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    (ok (get attending-practitioner record-data))
  )
)

;; Read-only function to get record creation timestamp
(define-public (get-creation-timestamp (sequence-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    (ok (get creation-block record-data))
  )
)

;; Read-only function to get total system record count
(define-public (get-total-records-count)
  (ok (var-get total-records-indexed))
)

;; Read-only function to get record size in bytes
(define-public (get-record-size-info (sequence-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    (ok (get record-byte-size record-data))
  )
)

;; Read-only function to retrieve diagnostic notes
(define-public (get-diagnostic-notes (sequence-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    (ok (get diagnostic-notes record-data))
  )
)

;; Function to check access permissions for specific user
(define-public (check-access-permissions (sequence-id uint) (accessor-principal principal))
  (let
    (
      (permission-data (unwrap! (map-get? record-access-permissions { record-sequence-id: sequence-id, accessor-principal: accessor-principal }) ERR_ACCESS_DENIED))
    )
    (ok (get has-access-rights permission-data))
  )
)

;; Function to update existing medical record information
(define-public (modify-record-data
  (sequence-id uint)
  (updated-patient-code (string-ascii 64))
  (updated-record-size uint)
  (updated-diagnostic-notes (string-ascii 128))
  (updated-classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record-data (unwrap! (map-get? medical-records-vault { record-sequence-id: sequence-id }) ERR_RECORD_NOT_EXISTS))
    )
    ;; Validate caller authority and input parameters
    (asserts! (record-exists-in-vault? sequence-id) ERR_RECORD_NOT_EXISTS)
    (asserts! (is-eq (get attending-practitioner existing-record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-patient-code) u0) ERR_MALFORMED_IDENTIFIER)
    (asserts! (< (len updated-patient-code) u65) ERR_MALFORMED_IDENTIFIER)
    (asserts! (> updated-record-size u0) ERR_INVALID_RECORD_SIZE)
    (asserts! (< updated-record-size u1000000000) ERR_INVALID_RECORD_SIZE)
    (asserts! (> (len updated-diagnostic-notes) u0) ERR_MALFORMED_IDENTIFIER)
    (asserts! (< (len updated-diagnostic-notes) u129) ERR_MALFORMED_IDENTIFIER)
    (asserts! (validate-tags-collection updated-classification-tags) ERR_INVALID_TAG_FORMAT)

    ;; Apply updates to medical record
    (map-set medical-records-vault
      { record-sequence-id: sequence-id }
      (merge existing-record-data { 
        patient-code: updated-patient-code, 
        record-byte-size: updated-record-size, 
        diagnostic-notes: updated-diagnostic-notes, 
        classification-tags: updated-classification-tags 
      })
    )
    (ok true)
  )
)

