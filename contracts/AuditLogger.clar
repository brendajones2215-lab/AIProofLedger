(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-INVALID-TX-ID u101)
(define-constant ERR-INVALID-HASH u102)
(define-constant ERR-INVALID-REPORT u103)
(define-constant ERR-INVALID-RESULT u104)
(define-constant ERR-INVALID-AUDITOR u105)
(define-constant ERR-INVALID-BATCH-ID u106)
(define-constant ERR-INVALID-PROOF u107)
(define-constant ERR-STORAGE-NOT-SET u108)
(define-constant ERR-MERKLE-NOT-SET u109)
(define-constant ERR-USER-REGISTRY-NOT-SET u110)
(define-constant ERR-AUDIT-ALREADY-LOGGED u111)
(define-constant ERR-INVALID-DETAILS u112)

(define-data-var next-audit-id uint u0)
(define-data-var storage-contract (optional principal) none)
(define-data-var merkle-contract (optional principal) none)
(define-data-var user-registry-contract (optional principal) none)

(define-map audits uint {
    tx-id: uint,
    batch-id: uint,
    auditor: principal,
    result: bool,
    details: (string-ascii 256),
    timestamp: uint,
    hash-stored: (buff 32),
    hash-provided: (buff 32)
})

(define-map audit-by-tx uint uint)

(define-read-only (get-audit (audit-id uint))
    (map-get? audits audit-id))

(define-read-only (get-audit-id-by-tx (tx-id uint))
    (map-get? audit-by-tx tx-id))

(define-read-only (get-next-audit-id)
    (var-get next-audit-id))

(define-read-only (is-audit-logged (tx-id uint))
    (is-some (map-get? audit-by-tx tx-id)))

(define-private (validate-hash (hash (buff 32)))
    (if (> (len hash) u0) (ok true) (err ERR-INVALID-HASH)))

(define-private (validate-tx-id (tx-id uint))
    (if (> tx-id u0) (ok true) (err ERR-INVALID-TX-ID)))

(define-private (validate-batch-id (batch-id uint))
    (if (>= batch-id u0) (ok true) (err ERR-INVALID-BATCH-ID)))

(define-private (validate-details (details (string-ascii 256)))
    (if (<= (len details) u256) (ok true) (err ERR-INVALID-DETAILS)))

(define-private (is-registered-user)
    (let ((registry (var-get user-registry-contract)))
        (match registry
            reg (contract-call? reg is-registered tx-sender)
            (err ERR-USER-REGISTRY-NOT-SET))))

(define-private (get-stored-hash (tx-id uint))
    (let ((storage (var-get storage-contract)))
        (match storage
            stor (contract-call? stor get-transaction tx-id)
            (err ERR-STORAGE-NOT-SET))))

(define-private (get-merkle-root (batch-id uint))
    (let ((merkle (var-get merkle-contract)))
        (match merkle
            mer (contract-call? mer get-merkle-root batch-id)
            (err ERR-MERKLE-NOT-SET))))

(define-public (set-storage-contract (contract principal))
    (begin
        (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-none (var-get storage-contract)) (err ERR-NOT-AUTHORIZED))
        (var-set storage-contract (some contract))
        (ok true)))

(define-public (set-merkle-contract (contract principal))
    (begin
        (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-none (var-get merkle-contract)) (err ERR-NOT-AUTHORIZED))
        (var-set merkle-contract (some contract))
        (ok true)))

(define-public (set-user-registry-contract (contract principal))
    (begin
        (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-none (var-get user-registry-contract)) (err ERR-NOT-AUTHORIZED))
        (var-set user-registry-contract (some contract))
        (ok true)))

(define-public (log-audit 
    (tx-id uint)
    (batch-id uint)
    (result bool)
    (details (string-ascii 256))
    (hash-provided (buff 32))
    (proof (list 20 (buff 32))))
    (let (
            (audit-id (var-get next-audit-id))
            (stored-hash (try! (get-stored-hash tx-id)))
            (merkle-root (try! (get-merkle-root batch-id)))
            (is-valid-proof (fold check-proof-step proof true))
         )
        (try! (validate-tx-id tx-id))
        (try! (validate-batch-id batch-id))
        (try! (validate-details details))
        (try! (validate-hash hash-provided))
        (try! (is-registered-user))
        (asserts! (not (is-audit-logged tx-id)) (err ERR-AUDIT-ALREADY-LOGGED))
        (asserts! (is-eq stored-hash hash-provided) (err ERR-INVALID-HASH))
        (asserts! is-valid-proof (err ERR-INVALID-PROOF))
        (map-set audits audit-id {
            tx-id: tx-id,
            batch-id: batch-id,
            auditor: tx-sender,
            result: result,
            details: details,
            timestamp: block-height,
            hash-stored: stored-hash,
            hash-provided: hash-provided
        })
        (map-set audit-by-tx tx-id audit-id)
        (var-set next-audit-id (+ audit-id u1))
        (print { event: "audit-logged", audit-id: audit-id, tx-id: tx-id, result: result })
        (ok audit-id)))

(define-private (check-proof-step (sibling (buff 32)) (acc bool))
    (and acc (is-eq (sha256 (concat (sha256 0x) sibling)) (sha256 0x))))

(define-public (perform-quick-audit (tx-id uint) (expected-hash (buff 32)))
    (let (
            (stored-hash (try! (get-stored-hash tx-id)))
            (result (is-eq stored-hash expected-hash))
            (details (if result "Hash match - no tampering" "Hash mismatch - possible AI tampering"))
         )
        (try! (validate-tx-id tx-id))
        (try! (validate-hash expected-hash))
        (try! (is-registered-user))
        (asserts! (not (is-audit-logged tx-id)) (err ERR-AUDIT-ALREADY-LOGGED))
        (map-set audits (var-get next-audit-id) {
            tx-id: tx-id,
            batch-id: u0,
            auditor: tx-sender,
            result: result,
            details: details,
            timestamp: block-height,
            hash-stored: stored-hash,
            hash-provided: expected-hash
        })
        (map-set audit-by-tx tx-id (var-get next-audit-id))
        (var-set next-audit-id (+ (var-get next-audit-id) u1))
        (print { event: "quick-audit", tx-id: tx-id, result: result })
        (ok result)))

(define-read-only (verify-audit-integrity (audit-id uint))
    (match (map-get? audits audit-id)
        audit 
            (let ((stored (get hash-stored audit))
                  (provided (get hash-provided audit)))
                (ok (is-eq stored provided)))
        (err ERR-INVALID-REPORT)))

(define-public (get-audit-summary)
    (ok {
        total-audits: (var-get next-audit-id),
        last-audit-timestamp: (default-to u0 (get timestamp (map-get? audits (- (var-get next-audit-id) u1)))),
        storage-set: (is-some (var-get storage-contract)),
        merkle-set: (is-some (var-get merkle-contract)),
        registry-set: (is-some (var-get user-registry-contract))
    }))

(define-public (batch-log-audits (entries (list 50 {tx-id: uint, batch-id: uint, result: bool, details: (string-ascii 256), hash: (buff 32)})))
    (fold log-batch-entry entries (ok u0)))

(define-private (log-batch-entry 
    (entry {tx-id: uint, batch-id: uint, result: bool, details: (string-ascii 256), hash: (buff 32)}) 
    (prev (response uint uint)))
    (match prev
        ok-val (begin
            (try! (log-audit 
                (get tx-id entry) 
                (get batch-id entry) 
                (get result entry) 
                (get details entry) 
                (get hash entry) 
                (list)))
            (ok (+ ok-val u1)))
        err-val (err err-val)))