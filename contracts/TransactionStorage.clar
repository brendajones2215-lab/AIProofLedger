;; TransactionStorage.clar
(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-TRANSACTION-NOT-FOUND u101)
(define-constant ERR-INVALID-HASH u102)
(define-constant ERR-INVALID-METADATA u103)
(define-constant ERR-INVALID-TIMESTAMP u104)
(define-constant ERR-UPDATE-NOT-ALLOWED u105)
(define-constant ERR-MAX-TRANSACTIONS-EXCEEDED u106)
(define-constant ERR-INVALID-OWNER u107)
(define-constant ERR-INVALID-BATCH-SIZE u108)
(define-constant ERR-BATCH-NOT-FOUND u109)
(define-constant ERR-INVALID-PROOF u110)

(define-data-var next-transaction-id uint u0)
(define-data-var next-batch-id uint u0)
(define-data-var max-transactions-per-batch uint u100)
(define-data-var max-total-transactions uint u1000000)
(define-data-var contract-owner principal tx-sender)
(define-data-var paused bool false)

(define-map transactions
  uint
  {
    hash: (buff 32),
    owner: principal,
    timestamp: uint,
    metadata: (string-utf8 256),
    batch-id: uint,
    immutable: bool
  }
)

(define-map transaction-hashes
  (buff 32)
  uint
)

(define-map batches
  uint
  {
    root-hash: (buff 32),
    transaction-count: uint,
    created-at: uint,
    finalized: bool
  }
)

(define-map batch-transactions
  { batch-id: uint, tx-index: uint }
  uint
)

(define-read-only (get-transaction (id uint))
  (map-get? transactions id)
)

(define-read-only (get-transaction-by-hash (hash (buff 32)))
  (map-get? transaction-hashes hash)
)

(define-read-only (get-batch (batch-id uint))
  (map-get? batches batch-id)
)

(define-read-only (get-transaction-in-batch (batch-id uint) (index uint))
  (map-get? batch-transactions { batch-id: batch-id, tx-index: index })
)

(define-read-only (is-paused)
  (var-get paused)
)

(define-read-only (get-contract-owner)
  (ok (var-get contract-owner))
)

(define-read-only (get-next-transaction-id)
  (ok (var-get next-transaction-id))
)

(define-read-only (get-next-batch-id)
  (ok (var-get next-batch-id))
)

(define-private (validate-hash (hash (buff 32)))
  (if (is-eq (len hash) u32)
      (ok true)
      (err ERR-INVALID-HASH))
)

(define-private (validate-metadata (metadata (string-utf8 256)))
  (if (<= (len metadata) u256)
      (ok true)
      (err ERR-INVALID-METADATA))
)

(define-private (assert-not-paused)
  (asserts! (not (var-get paused)) (err ERR-NOT-AUTHORIZED))
)

(define-private (assert-owner)
  (asserts! (is-eq tx-sender (var-get contract-owner)) (err ERR-NOT-AUTHORIZED))
)

(define-public (set-paused (new-state bool))
  (begin
    (try! (assert-owner))
    (var-set paused new-state)
    (ok true))
)

(define-public (transfer-ownership (new-owner principal))
  (begin
    (try! (assert-owner))
    (var-set contract-owner new-owner)
    (ok true))
)

(define-public (set-max-transactions-per-batch (new-max uint))
  (begin
    (try! (assert-owner))
    (asserts! (and (> new-max u0) (<= new-max u500)) (err ERR-INVALID-BATCH-SIZE))
    (var-set max-transactions-per-batch new-max)
    (ok true))
)

(define-public (set-max-total-transactions (new-max uint))
  (begin
    (try! (assert-owner))
    (asserts! (> new-max (var-get next-transaction-id)) (err ERR-INVALID-BATCH-SIZE))
    (var-set max-total-transactions new-max)
    (ok true))
)

(define-public (store-transaction
  (hash (buff 32))
  (metadata (string-utf8 256))
)
  (let (
    (tx-id (var-get next-transaction-id))
    (current-count (var-get next-transaction-id))
    (max-count (var-get max-total-transactions))
  )
    (try! (assert-not-paused))
    (asserts! (< current-count max-count) (err ERR-MAX-TRANSACTIONS-EXCEEDED))
    (try! (validate-hash hash))
    (try! (validate-metadata metadata))
    (asserts! (is-none (map-get? transaction-hashes hash)) (err ERR-INVALID-HASH))
    (map-set transactions tx-id
      {
        hash: hash,
        owner: tx-sender,
        timestamp: block-height,
        metadata: metadata,
        batch-id: u0,
        immutable: false
      }
    )
    (map-set transaction-hashes hash tx-id)
    (var-set next-transaction-id (+ tx-id u1))
    (ok tx-id)
  )
)

(define-public (store-transaction-in-batch
  (hash (buff 32))
  (metadata (string-utf8 256))
  (batch-id uint)
)
  (let (
    (tx-id (var-get next-transaction-id))
    (batch (unwrap! (map-get? batches batch-id) (err ERR-BATCH-NOT-FOUND)))
    (tx-count (get transaction-count batch))
    (max-per-batch (var-get max-transactions-per-batch))
  )
    (try! (assert-not-paused))
    (asserts! (not (get finalized batch)) (err ERR-UPDATE-NOT-ALLOWED))
    (asserts! (< tx-count max-per-batch) (err ERR-INVALID-BATCH-SIZE))
    (try! (validate-hash hash))
    (try! (validate-metadata metadata))
    (asserts! (is-none (map-get? transaction-hashes hash)) (err ERR-INVALID-HASH))
    (map-set transactions tx-id
      {
        hash: hash,
        owner: tx-sender,
        timestamp: block-height,
        metadata: metadata,
        batch-id: batch-id,
        immutable: false
      }
    )
    (map-set transaction-hashes hash tx-id)
    (map-set batch-transactions { batch-id: batch-id, tx-index: tx-count } tx-id)
    (map-set batches batch-id
      (merge batch { transaction-count: (+ tx-count u1) })
    )
    (var-set next-transaction-id (+ tx-id u1))
    (ok tx-id)
  )
)

(define-public (create-batch)
  (let (
    (batch-id (var-get next-batch-id))
  )
    (try! (assert-not-paused))
    (map-set batches batch-id
      {
        root-hash: 0x,
        transaction-count: u0,
        created-at: block-height,
        finalized: false
      }
    )
    (var-set next-batch-id (+ batch-id u1))
    (ok batch-id)
  )
)

(define-public (finalize-batch (batch-id uint) (root-hash (buff 32)))
  (let (
    (batch (unwrap! (map-get? batches batch-id) (err ERR-BATCH-NOT-FOUND)))
  )
    (try! (assert-not-paused))
    (asserts! (not (get finalized batch)) (err ERR-UPDATE-NOT-ALLOWED))
    (try! (validate-hash root-hash))
    (map-set batches batch-id
      (merge batch
        {
          root-hash: root-hash,
          finalized: true
        }
      )
    )
    (ok true)
  )
)

(define-public (mark-transaction-immutable (tx-id uint))
  (let (
    (tx (unwrap! (map-get? transactions tx-id) (err ERR-TRANSACTION-NOT-FOUND)))
  )
    (asserts! (is-eq (get owner tx) tx-sender) (err ERR-INVALID-OWNER))
    (asserts! (not (get immutable tx)) (err ERR-UPDATE-NOT-ALLOWED))
    (map-set transactions tx-id
      (merge tx { immutable: true })
    )
    (ok true)
  )
)

(define-public (verify-transaction-in-batch
  (tx-id uint)
  (batch-id uint)
  (expected-index uint)
)
  (let (
    (tx (unwrap! (map-get? transactions tx-id) (err ERR-TRANSACTION-NOT-FOUND)))
    (batch (unwrap! (map-get? batches batch-id) (err ERR-BATCH-NOT-FOUND)))
    (mapped-id (map-get? batch-transactions { batch-id: batch-id, tx-index: expected-index }))
  )
    (asserts! (get finalized batch) (err ERR-UPDATE-NOT-ALLOWED))
    (asserts! (is-eq (get batch-id tx) batch-id) (err ERR-INVALID-PROOF))
    (asserts! (is-some mapped-id) (err ERR-INVALID-PROOF))
    (asserts! (is-eq (unwrap! mapped-id (err ERR-INVALID-PROOF)) tx-id) (err ERR-INVALID-PROOF))
    (ok true)
  )
)