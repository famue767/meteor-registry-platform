;; meteor-registry-platform
;; ========================================
;; SYSTEM ADMINISTRATOR CONSTANT
;; ========================================
(define-constant PROTOCOL_ADMIN tx-sender)

;; ========================================
;; ERROR CONSTANTS DECLARATION
;; ========================================
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_NAME_INVALID (err u303))
(define-constant ERR_PARAMS_INVALID (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_ZONE_INVALID (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_VIEW_DENIED (err u308))
(define-constant ERR_TOKEN_INVALID (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_WISH_EXISTS (err u311))
(define-constant ERR_WISH_MISSING (err u312))

;; ========================================
;; GLOBAL STATE TRACKING
;; ========================================
(define-data-var total-entries-counter uint u0)

;; ========================================
;; PRIMARY STORAGE STRUCTURES
;; ========================================

(define-map archive-entries
  { entry-id: uint }
  {
    entry-name: (string-ascii 64),
    entry-controller: principal,
    mass-value: uint,
    creation-height: uint,
    source-zone: (string-ascii 32),
    metadata-info: (string-ascii 128),
    classification-list: (list 10 (string-ascii 32))
  }
)

(define-map desire-tracking
  { tracker-principal: principal, desired-entry: uint }
  {
    desire-added: uint,
    desire-updated: uint
  }
)

(define-map permission-records
  { entry-id: uint, accessor-principal: principal }
  { 
    permission-status: bool,
    permission-giver: principal,
    permission-height: uint
  }
)


;; ========================================
;; OWNERSHIP TRANSFER OPERATIONS
;; ========================================

(define-public (reassign-controller (id uint) (new-controller principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-controller id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-controller tx-sender)) ERR_TOKEN_INVALID)
    (asserts! (is-principal-valid new-controller) ERR_PRINCIPAL_INVALID)

    (map-set archive-entries
      { entry-id: id }
      (merge entry-data { entry-controller: new-controller })
    )

    (map-set permission-records
      { entry-id: id, accessor-principal: new-controller }
      {
        permission-status: true,
        permission-giver: tx-sender,
        permission-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ENTRY MODIFICATION OPERATIONS
;; ========================================

(define-public (update-entry-details (id uint) (new-name (string-ascii 64)) (new-mass uint) 
                                     (new-zone (string-ascii 32)) (new-info (string-ascii 128)) 
                                     (new-classifications (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get entry-controller entry-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-name) u65) ERR_NAME_INVALID)
    (asserts! (> new-mass u0) ERR_PARAMS_INVALID)
    (asserts! (< new-mass u1000000000) ERR_PARAMS_INVALID)
    (asserts! (> (len new-zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len new-zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len new-info) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-info) u129) ERR_NAME_INVALID)
    (asserts! (are-valid-tags new-classifications) ERR_NAME_INVALID)

    (map-set archive-entries
      { entry-id: id }
      (merge entry-data { 
        entry-name: new-name, 
        mass-value: new-mass, 
        source-zone: new-zone, 
        metadata-info: new-info, 
        classification-list: new-classifications 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ADVANCED AUTHENTICATION SYSTEM
;; ========================================

(define-public (verify-with-code (id uint) (code uint) (operation (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-records { entry-id: id, accessor-principal: tx-sender }) ERR_VIEW_DENIED))
      (computed-hash (+ id block-height (get mass-value entry-data)))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (has-view-rights id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len operation) u0) ERR_NAME_INVALID)
    (asserts! (< (len operation) u33) ERR_NAME_INVALID)
    (asserts! (> code u0) ERR_TOKEN_INVALID)

    (asserts! (is-eq (mod computed-hash u1000) (mod code u1000)) ERR_TOKEN_INVALID)

    (map-set permission-records
      { entry-id: id, accessor-principal: tx-sender }
      (merge perm-data { permission-height: block-height })
    )

    (ok computed-hash)
  )
)

;; ========================================
;; INTERNAL HELPER FUNCTIONS
;; ========================================

(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (are-valid-tags (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

(define-private (does-entry-exist (id uint))
  (is-some (map-get? archive-entries { entry-id: id }))
)

(define-private (is-entry-controller (id uint) (principal-check principal))
  (match (map-get? archive-entries { entry-id: id })
    entry-data (is-eq (get entry-controller entry-data) principal-check)
    false
  )
)

(define-private (is-principal-valid (principal-check principal))
  (not (is-eq principal-check 'ST000000000000000000002AMW42H))
)

(define-private (has-view-rights (id uint) (principal-check principal))
  (match (map-get? permission-records { entry-id: id, accessor-principal: principal-check })
    perm-data (get permission-status perm-data)
    false
  )
)

(define-private (is-on-desire-list (id uint) (principal-check principal))
  (is-some (map-get? desire-tracking { tracker-principal: principal-check, desired-entry: id }))
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

(define-read-only (check-view-rights (id uint) (principal-check principal))
  (ok (has-view-rights id principal-check))
)

;; ========================================
;; ENTRY CREATION FUNCTIONALITY
;; ========================================

(define-public (create-archive-entry (name (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                                     (info (string-ascii 128)) (classifications (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get total-entries-counter) u1))
    )
    (asserts! (> (len name) u0) ERR_NAME_INVALID)
    (asserts! (< (len name) u65) ERR_NAME_INVALID)
    (asserts! (> mass u0) ERR_PARAMS_INVALID)
    (asserts! (< mass u1000000000) ERR_PARAMS_INVALID)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len info) u0) ERR_NAME_INVALID)
    (asserts! (< (len info) u129) ERR_NAME_INVALID)
    (asserts! (are-valid-tags classifications) ERR_NAME_INVALID)

    (map-insert archive-entries
      { entry-id: new-id }
      {
        entry-name: name,
        entry-controller: tx-sender,
        mass-value: mass,
        creation-height: block-height,
        source-zone: zone,
        metadata-info: info,
        classification-list: classifications
      }
    )

    (map-insert permission-records
      { entry-id: new-id, accessor-principal: tx-sender }
      { 
        permission-status: true,
        permission-giver: tx-sender,
        permission-height: block-height
      }
    )
    (var-set total-entries-counter new-id)
    (ok new-id)
  )
)

;; ========================================
;; PERMISSION MANAGEMENT OPERATIONS
;; ========================================

(define-public (authorize-viewer (id uint) (viewer principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-controller id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_INVALID)

    (map-set permission-records
      { entry-id: id, accessor-principal: viewer }
      { 
        permission-status: true,
        permission-giver: tx-sender,
        permission-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-viewer (id uint) (viewer principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-records { entry-id: id, accessor-principal: viewer }) ERR_UNAUTHORIZED))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-controller id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_INVALID)

    (map-delete permission-records { entry-id: id, accessor-principal: viewer })
    (if (is-on-desire-list id viewer)
      (map-delete desire-tracking { tracker-principal: viewer, desired-entry: id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; AUDIT LOGGING SYSTEM
;; ========================================

(define-public (log-interaction (id uint) (interaction (string-ascii 32)) (description (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (has-view-rights id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len interaction) u0) ERR_NAME_INVALID)
    (asserts! (< (len interaction) u33) ERR_NAME_INVALID)
    (asserts! (> (len description) u0) ERR_NAME_INVALID)
    (asserts! (< (len description) u97) ERR_NAME_INVALID)

    (map-set permission-records
      { entry-id: id, accessor-principal: tx-sender }
      { 
        permission-status: true,
        permission-giver: tx-sender,
        permission-height: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VALIDATION SYSTEM
;; ========================================

(define-public (verify-entry-integrity (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
      (controller-perm (map-get? permission-records { entry-id: id, accessor-principal: (get entry-controller entry-data) }))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-controller id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some controller-perm) ERR_VIEW_DENIED)
    (asserts! (and (> (len (get entry-name entry-data)) u0) (< (len (get entry-name entry-data)) u65)) ERR_NAME_INVALID)
    (asserts! (and (> (get mass-value entry-data) u0) (< (get mass-value entry-data) u1000000000)) ERR_PARAMS_INVALID)
    (asserts! (and (> (len (get source-zone entry-data)) u0) (< (len (get source-zone entry-data)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get metadata-info entry-data)) u0) (< (len (get metadata-info entry-data)) u129)) ERR_NAME_INVALID)
    (asserts! (are-valid-tags (get classification-list entry-data)) ERR_NAME_INVALID)

    (ok true)
  )
)

;; ========================================
;; EMERGENCY OVERRIDE FUNCTIONALITY
;; ========================================

(define-public (emergency-reassignment (id uint) (new-controller principal) (justification (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-principal-valid new-controller) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_NAME_INVALID)
    (asserts! (< (len justification) u65) ERR_NAME_INVALID)
    (asserts! (not (is-eq new-controller (get entry-controller entry-data))) ERR_TOKEN_INVALID)

    (map-set archive-entries
      { entry-id: id }
      (merge entry-data { entry-controller: new-controller })
    )

    (map-set permission-records
      { entry-id: id, accessor-principal: new-controller }
      {
        permission-status: true,
        permission-giver: PROTOCOL_ADMIN,
        permission-height: block-height
      }
    )
    (ok true)
  )
)

