;; cobalt-ownership-hub

;; Response codes for transaction outcomes
(define-constant ERR_ASSET_NOT_FOUND (err u301))
(define-constant ERR_ASSET_ALREADY_REGISTERED (err u302))
(define-constant ERR_INVALID_DESCRIPTOR (err u303))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_COORDINATE_FORMAT_ERROR (err u306))
(define-constant ERR_TRANSACTION_FORBIDDEN (err u307))
(define-constant ERR_ACCESS_DENIED (err u308))
(define-constant ERR_IDENTITY_CONFLICT (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_TRACKING_DUPLICATE (err u311))
(define-constant ERR_TRACKING_NOT_FOUND (err u312))

;; System administrator principal
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; Counter for registered assets
(define-data-var registered-asset-count uint u0)

;; Core asset metadata repository
(define-map asset-metadata-store
  { asset-id: uint }
  {
    descriptor-text: (string-ascii 64),
    controller-principal: principal,
    quantified-value: uint,
    registration-block: uint,
    coordinate-string: (string-ascii 32),
    metadata-notes: (string-ascii 128),
    attribute-tags: (list 10 (string-ascii 32))
  }
)

;; Custodian tracking preferences
(define-map tracking-preferences-map
  { tracker-principal: principal, asset-id: uint }
  {
    tracking-initiated-block: uint,
    tracking-updated-block: uint
  }
)

;; Access control permissions
(define-map access-control-registry
  { asset-id: uint, accessor-principal: principal }
  { 
    access-granted: bool,
    grantor-principal: principal,
    grant-block-height: uint
  }
)

;; Validate quantified value boundaries
(define-private (value-in-acceptable-range (value uint))
  (and (> value u0) (< value u1000000000))
)

;; Check asset registration status
(define-private (asset-is-registered (asset-id uint))
  (is-some (map-get? asset-metadata-store { asset-id: asset-id }))
)

;; Verify controller ownership
(define-private (is-asset-controller (asset-id uint) (controller principal))
  (match (map-get? asset-metadata-store { asset-id: asset-id })
    metadata (is-eq (get controller-principal metadata) controller)
    false
  )
)

;; Principal address validation
(define-private (principal-is-valid (address principal))
  (not (is-eq address 'ST000000000000000000002AMW42H))
)

;; Access permission verification
(define-private (has-access-permission (asset-id uint) (accessor principal))
  (match (map-get? access-control-registry { asset-id: asset-id, accessor-principal: accessor })
    permission-record (get access-granted permission-record)
    false
  )
)

;; Check tracking status
(define-private (is-tracking-asset (asset-id uint) (tracker principal))
  (is-some (map-get? tracking-preferences-map { tracker-principal: tracker, asset-id: asset-id }))
)

;; Modify asset metadata
(define-public (modify-asset-metadata (asset-id uint) (updated-descriptor (string-ascii 64)) (updated-value uint) 
                                       (updated-coordinates (string-ascii 32)) (updated-notes (string-ascii 128)) 
                                       (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get controller-principal current-metadata) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len updated-descriptor) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len updated-descriptor) u65) ERR_INVALID_DESCRIPTOR)
    (asserts! (value-in-acceptable-range updated-value) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len updated-coordinates) u0) ERR_COORDINATE_FORMAT_ERROR)
    (asserts! (< (len updated-coordinates) u33) ERR_COORDINATE_FORMAT_ERROR)
    (asserts! (> (len updated-notes) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len updated-notes) u129) ERR_INVALID_DESCRIPTOR)
    (asserts! (tag-collection-is-valid updated-tags) ERR_INVALID_DESCRIPTOR)

    (map-set asset-metadata-store
      { asset-id: asset-id }
      (merge current-metadata { 
        descriptor-text: updated-descriptor, 
        quantified-value: updated-value, 
        coordinate-string: updated-coordinates, 
        metadata-notes: updated-notes, 
        attribute-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Transfer controller privileges
(define-public (transfer-controller-rights (asset-id uint) (recipient-principal principal))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-asset-controller asset-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_IDENTITY_CONFLICT)
    (asserts! (principal-is-valid recipient-principal) ERR_PRINCIPAL_INVALID)

    (map-set asset-metadata-store
      { asset-id: asset-id }
      (merge current-metadata { controller-principal: recipient-principal })
    )

    (map-set access-control-registry
      { asset-id: asset-id, accessor-principal: recipient-principal }
      {
        access-granted: true,
        grantor-principal: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Authorize accessor for viewing
(define-public (authorize-accessor (asset-id uint) (accessor principal))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-asset-controller asset-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_IDENTITY_CONFLICT)

    (map-set access-control-registry
      { asset-id: asset-id, accessor-principal: accessor }
      { 
        access-granted: true,
        grantor-principal: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)


;; Extract quantified value
(define-private (extract-asset-value (asset-id uint))
  (default-to u0 
    (get quantified-value 
      (map-get? asset-metadata-store { asset-id: asset-id })
    )
  )
)

;; Single attribute validation
(define-private (single-tag-is-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Collection attribute validation
(define-private (tag-collection-is-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter single-tag-is-valid tags)) (len tags))
  )
)

;; Register new asset in system
(define-public (register-new-asset (descriptor (string-ascii 64)) (value uint) (coordinates (string-ascii 32)) 
                                    (notes (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-asset-id (+ (var-get registered-asset-count) u1))
    )
    (asserts! (> (len descriptor) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len descriptor) u65) ERR_INVALID_DESCRIPTOR)
    (asserts! (value-in-acceptable-range value) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len coordinates) u0) ERR_COORDINATE_FORMAT_ERROR)
    (asserts! (< (len coordinates) u33) ERR_COORDINATE_FORMAT_ERROR)
    (asserts! (> (len notes) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len notes) u129) ERR_INVALID_DESCRIPTOR)
    (asserts! (tag-collection-is-valid tags) ERR_INVALID_DESCRIPTOR)

    (map-insert asset-metadata-store
      { asset-id: new-asset-id }
      {
        descriptor-text: descriptor,
        controller-principal: tx-sender,
        quantified-value: value,
        registration-block: block-height,
        coordinate-string: coordinates,
        metadata-notes: notes,
        attribute-tags: tags
      }
    )

    (map-insert access-control-registry
      { asset-id: new-asset-id, accessor-principal: tx-sender }
      { 
        access-granted: true,
        grantor-principal: tx-sender,
        grant-block-height: block-height
      }
    )

    (var-set registered-asset-count new-asset-id)
    (ok new-asset-id)
  )
)

;; Revoke accessor authorization
(define-public (revoke-accessor-authorization (asset-id uint) (accessor principal))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-registry { asset-id: asset-id, accessor-principal: accessor }) ERR_PERMISSION_DENIED))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-asset-controller asset-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_IDENTITY_CONFLICT)

    (map-delete access-control-registry { asset-id: asset-id, accessor-principal: accessor })

    (if (is-tracking-asset asset-id accessor)
      (map-delete tracking-preferences-map { tracker-principal: accessor, asset-id: asset-id })
      true
    )
    (ok true)
  )
)

;; Enable asset tracking
(define-public (enable-asset-tracking (asset-id uint))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (has-access-permission asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-tracking-asset asset-id tx-sender)) ERR_TRACKING_DUPLICATE)

    (map-insert tracking-preferences-map
      { tracker-principal: tx-sender, asset-id: asset-id }
      {
        tracking-initiated-block: block-height,
        tracking-updated-block: block-height
      }
    )
    (ok true)
  )
)

;; Administrative controller reassignment
(define-public (admin-reassign-controller (asset-id uint) (replacement-controller principal) (reason-code (string-ascii 64)))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERR_PERMISSION_DENIED)
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (principal-is-valid replacement-controller) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len reason-code) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len reason-code) u65) ERR_INVALID_DESCRIPTOR)
    (asserts! (not (is-eq replacement-controller (get controller-principal current-metadata))) ERR_IDENTITY_CONFLICT)

    (map-set asset-metadata-store
      { asset-id: asset-id }
      (merge current-metadata { controller-principal: replacement-controller })
    )

    (map-set access-control-registry
      { asset-id: asset-id, accessor-principal: replacement-controller }
      {
        access-granted: true,
        grantor-principal: SYSTEM_ADMINISTRATOR,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Execute multi-factor verification
(define-public (execute-verification-protocol (asset-id uint) (verification-token uint) (operation-code (string-ascii 32)))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-registry { asset-id: asset-id, accessor-principal: tx-sender }) ERR_ACCESS_DENIED))
      (computed-hash (+ asset-id block-height (get quantified-value current-metadata)))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (has-access-permission asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-code) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len operation-code) u33) ERR_INVALID_DESCRIPTOR)
    (asserts! (> verification-token u0) ERR_IDENTITY_CONFLICT)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-token u1000)) ERR_IDENTITY_CONFLICT)

    (map-set access-control-registry
      { asset-id: asset-id, accessor-principal: tx-sender }
      (merge access-record { grant-block-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Record transaction audit trail
(define-public (record-audit-transaction (asset-id uint) (transaction-type (string-ascii 32)) (transaction-metadata (string-ascii 96)))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (has-access-permission asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len transaction-type) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len transaction-type) u33) ERR_INVALID_DESCRIPTOR)
    (asserts! (> (len transaction-metadata) u0) ERR_INVALID_DESCRIPTOR)
    (asserts! (< (len transaction-metadata) u97) ERR_INVALID_DESCRIPTOR)

    (map-set access-control-registry
      { asset-id: asset-id, accessor-principal: tx-sender }
      { 
        access-granted: true,
        grantor-principal: tx-sender,
        grant-block-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Validate asset data integrity
(define-public (validate-asset-integrity (asset-id uint))
  (let
    (
      (current-metadata (unwrap! (map-get? asset-metadata-store { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
      (controller-access-data (map-get? access-control-registry { asset-id: asset-id, accessor-principal: (get controller-principal current-metadata) }))
    )
    (asserts! (asset-is-registered asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-asset-controller asset-id tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some controller-access-data) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get descriptor-text current-metadata)) u0) (< (len (get descriptor-text current-metadata)) u65)) ERR_INVALID_DESCRIPTOR)
    (asserts! (value-in-acceptable-range (get quantified-value current-metadata)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get coordinate-string current-metadata)) u0) (< (len (get coordinate-string current-metadata)) u33)) ERR_COORDINATE_FORMAT_ERROR)
    (asserts! (and (> (len (get metadata-notes current-metadata)) u0) (< (len (get metadata-notes current-metadata)) u129)) ERR_INVALID_DESCRIPTOR)
    (asserts! (tag-collection-is-valid (get attribute-tags current-metadata)) ERR_INVALID_DESCRIPTOR)

    (ok true)
  )
)

