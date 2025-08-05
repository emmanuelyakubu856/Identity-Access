(define-constant contract-owner tx-sender)
(define-constant err-not-authorized (err u100))
(define-constant err-username-taken (err u101))
(define-constant err-invalid-username (err u102))
(define-constant err-already-registered (err u103))
(define-constant err-not-registered (err u104))
(define-constant err-invalid-status (err u105))
(define-constant err-blacklisted (err u106))

(define-constant err-not-verifier (err u201))
(define-constant err-invalid-verification (err u202))
(define-constant err-verification-exists (err u203))
(define-constant err-verification-not-found (err u204))

(define-data-var admin principal contract-owner)
(define-data-var total-verifications uint u0)

(define-data-var registration-enabled bool true)
(define-data-var total-users uint u0)

(define-map usernames { username: (string-ascii 50) } { owner: principal })
(define-map user-profiles principal { username: (string-ascii 50), status: (string-ascii 100), registered-at: uint })
(define-map blacklisted-users principal { is-blacklisted: bool })
(define-map username-metadata (string-ascii 50) { created-at: uint, last-updated: uint })

(define-read-only (get-username (user principal))
    (match (map-get? user-profiles user)
        profile (ok (get username profile))
        (err err-not-registered)
    )
)

(define-read-only (get-user-profile (user principal))
    (ok (map-get? user-profiles user))
)

(define-read-only (get-username-owner (username (string-ascii 50)))
    (ok (map-get? usernames {username: username}))
)

(define-read-only (is-username-taken (username (string-ascii 50)))
    (is-some (map-get? usernames {username: username}))
)

(define-read-only (is-user-blacklisted (user principal))
    (default-to 
        false
        (get is-blacklisted (map-get? blacklisted-users user))
    )
)

(define-read-only (get-total-users)
    (ok (var-get total-users))
)

(define-public (register-username (username (string-ascii 50)) (status (string-ascii 100)))
    (let
        (
            (user tx-sender)
            (current-block-height stacks-block-height)
        )
        (asserts! (var-get registration-enabled) err-not-authorized)
        (asserts! (not (is-username-taken username)) err-username-taken)
        (asserts! (not (is-user-blacklisted user)) err-blacklisted)
        (asserts! (> (len username) u0) err-invalid-username)
        (asserts! (is-none (map-get? user-profiles user)) err-already-registered)

        (map-set usernames
            {username: username}
            {owner: user}
        )

        (map-set user-profiles
            user
            {
                username: username,
                status: status,
                registered-at: current-block-height
            }
        )

        (map-set username-metadata
            username
            {
                created-at: current-block-height,
                last-updated: current-block-height
            }
        )

        (var-set total-users (+ (var-get total-users) u1))
        (ok true)
    )
)

(define-public (update-status (new-status (string-ascii 100)))
    (let
        (
            (user tx-sender)
            (current-profile (unwrap! (map-get? user-profiles user) err-not-registered))
        )
        (asserts! (not (is-user-blacklisted user)) err-blacklisted)
        
        (map-set user-profiles
            user
            (merge current-profile {status: new-status})
        )
        (ok true)
    )
)

(define-public (blacklist-user (user principal))
    (begin
        (asserts! (is-eq tx-sender (var-get admin)) err-not-authorized)
        (map-set blacklisted-users user {is-blacklisted: true})
        (ok true)
    )
)

(define-public (remove-from-blacklist (user principal))
    (begin
        (asserts! (is-eq tx-sender (var-get admin)) err-not-authorized)
        (map-set blacklisted-users user {is-blacklisted: false})
        (ok true)
    )
)

(define-public (toggle-registration)
    (begin
        (asserts! (is-eq tx-sender (var-get admin)) err-not-authorized)
        (ok (var-set registration-enabled (not (var-get registration-enabled))))
    )
)

(define-public (transfer-admin (new-admin principal))
    (begin
        (asserts! (is-eq tx-sender (var-get admin)) err-not-authorized)
        (ok (var-set admin new-admin))
    )
)




(define-map authorized-verifiers principal { is-authorized: bool, reputation-score: uint })
(define-map user-verifications { user: principal, verification-type: (string-ascii 50) } { verifier: principal, verified-at: uint, expires-at: uint, metadata: (string-ascii 200) })
(define-map verification-counts principal uint)

(define-read-only (is-authorized-verifier (verifier principal))
    (default-to false (get is-authorized (map-get? authorized-verifiers verifier)))
)

(define-read-only (get-verification (user principal) (verification-type (string-ascii 50)))
    (ok (map-get? user-verifications {user: user, verification-type: verification-type}))
)

(define-read-only (is-verification-valid (user principal) (verification-type (string-ascii 50)))
    (match (map-get? user-verifications {user: user, verification-type: verification-type})
        verification (> (get expires-at verification) stacks-block-height)
        false
    )
)

(define-read-only (get-user-verification-count (user principal))
    (default-to u0 (map-get? verification-counts user))
)

(define-read-only (get-verifier-reputation (verifier principal))
    (default-to u0 (get reputation-score (map-get? authorized-verifiers verifier)))
)

(define-public (authorize-verifier (verifier principal))
    (begin
        (asserts! (is-eq tx-sender (var-get admin)) err-not-authorized)
        (map-set authorized-verifiers verifier {is-authorized: true, reputation-score: u100})
        (ok true)
    )
)

(define-public (revoke-verifier (verifier principal))
    (begin
        (asserts! (is-eq tx-sender (var-get admin)) err-not-authorized)
        (map-set authorized-verifiers verifier {is-authorized: false, reputation-score: u0})
        (ok true)
    )
)

(define-public (verify-user (user principal) (verification-type (string-ascii 50)) (duration-blocks uint) (metadata (string-ascii 200)))
    (let
        (
            (verifier tx-sender)
            (current-block stacks-block-height)
            (expires-at (+ current-block duration-blocks))
        )
        (asserts! (is-authorized-verifier verifier) err-not-verifier)
        (asserts! (is-none (map-get? user-verifications {user: user, verification-type: verification-type})) err-verification-exists)
        
        (map-set user-verifications
            {user: user, verification-type: verification-type}
            {
                verifier: verifier,
                verified-at: current-block,
                expires-at: expires-at,
                metadata: metadata
            }
        )
        
        (map-set verification-counts user (+ (get-user-verification-count user) u1))
        (var-set total-verifications (+ (var-get total-verifications) u1))
        (ok true)
    )
)

(define-public (revoke-verification (user principal) (verification-type (string-ascii 50)))
    (let
        (
            (verifier tx-sender)
            (verification (unwrap! (map-get? user-verifications {user: user, verification-type: verification-type}) err-verification-not-found))
        )
        (asserts! (or (is-eq verifier (get verifier verification)) (is-eq verifier (var-get admin))) err-not-authorized)
        
        (map-delete user-verifications {user: user, verification-type: verification-type})
        (map-set verification-counts user (- (get-user-verification-count user) u1))
        (ok true)
    )
)

(define-map user-reputation-scores principal uint)

(define-read-only (calculate-user-reputation (user principal))
    (match (map-get? user-profiles user)
        profile (let
            (
                (verification-count (get-user-verification-count user))
                (account-age (- stacks-block-height (get registered-at profile)))
                (age-bonus (if (> account-age u1000) u20 (/ account-age u50)))
                (verification-bonus (* verification-count u15))
                (base-score u50)
            )
            (ok (+ base-score age-bonus verification-bonus))
        )
        (ok u0)
    )
)

(define-read-only (get-user-reputation (user principal))
    (default-to u0 (map-get? user-reputation-scores user))
)

(define-public (update-user-reputation (user principal))
    (let
        (
            (calculated-reputation (unwrap! (calculate-user-reputation user) (err u400)))
        )
        (map-set user-reputation-scores user calculated-reputation)
        (ok calculated-reputation)
    )
)

(define-read-only (get-reputation-tier (user principal))
    (let
        (
            (reputation (get-user-reputation user))
        )
        (if (>= reputation u150)
            (ok "premium")
            (if (>= reputation u100)
                (ok "verified")
                (if (>= reputation u50)
                    (ok "standard")
                    (ok "basic")
                )
            )
        )
    )
)