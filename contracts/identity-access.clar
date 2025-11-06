(define-constant contract-owner tx-sender)

(define-map role-memberships { role: (buff 32), member: principal } { active: bool })

(define-public (grant (role (buff 32)) (member principal))
  (if (is-eq tx-sender contract-owner)
    (begin
      (map-set role-memberships { role: role, member: member } { active: true })
      (ok true))
    (err u1)))

(define-public (revoke (role (buff 32)) (member principal))
  (if (is-eq tx-sender contract-owner)
    (begin
      (map-delete role-memberships { role: role, member: member })
      (ok true))
    (err u1)))

(define-read-only (has-role (role (buff 32)) (member principal))
  (match (map-get? role-memberships { role: role, member: member })
    entry (get active entry)
    false))

(define-read-only (is-owner (who principal))
  (is-eq who contract-owner))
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

(define-constant err-delegation-not-found (err u301))
(define-constant err-delegation-exists (err u302))
(define-constant err-invalid-delegation (err u303))

(define-map user-delegations { delegator: principal, delegate: principal } { permissions: (list 10 (string-ascii 20)), granted-at: uint, expires-at: uint })
(define-map delegate-count principal uint)

(define-read-only (has-delegation-permission (delegator principal) (delegate principal) (permission (string-ascii 20)))
    (match (map-get? user-delegations {delegator: delegator, delegate: delegate})
        delegation (and 
            (> (get expires-at delegation) stacks-block-height)
            (is-some (index-of (get permissions delegation) permission))
        )
        false
    )
)

(define-read-only (get-delegation (delegator principal) (delegate principal))
    (ok (map-get? user-delegations {delegator: delegator, delegate: delegate}))
)

(define-read-only (get-delegate-count (delegator principal))
    (default-to u0 (map-get? delegate-count delegator))
)

(define-read-only (is-delegation-active (delegator principal) (delegate principal))
    (match (map-get? user-delegations {delegator: delegator, delegate: delegate})
        delegation (> (get expires-at delegation) stacks-block-height)
        false
    )
)

(define-public (grant-delegation (delegate principal) (permissions (list 10 (string-ascii 20))) (duration-blocks uint))
    (let
        (
            (delegator tx-sender)
            (current-block stacks-block-height)
            (expires-at (+ current-block duration-blocks))
        )
        (asserts! (not (is-eq delegator delegate)) err-invalid-delegation)
        (asserts! (> (len permissions) u0) err-invalid-delegation)
        (asserts! (> duration-blocks u0) err-invalid-delegation)
        (asserts! (is-none (map-get? user-delegations {delegator: delegator, delegate: delegate})) err-delegation-exists)
        
        (map-set user-delegations
            {delegator: delegator, delegate: delegate}
            {
                permissions: permissions,
                granted-at: current-block,
                expires-at: expires-at
            }
        )
        
        (map-set delegate-count delegator (+ (get-delegate-count delegator) u1))
        (ok true)
    )
)

(define-public (revoke-delegation (delegate principal))
    (let
        (
            (delegator tx-sender)
        )
        (asserts! (is-some (map-get? user-delegations {delegator: delegator, delegate: delegate})) err-delegation-not-found)
        
        (map-delete user-delegations {delegator: delegator, delegate: delegate})
        (map-set delegate-count delegator (- (get-delegate-count delegator) u1))
        (ok true)
    )
)

(define-public (update-status-delegated (user principal) (new-status (string-ascii 100)))
    (let
        (
            (delegate tx-sender)
            (current-profile (unwrap! (map-get? user-profiles user) err-not-registered))
        )
        (asserts! (has-delegation-permission user delegate "update-status") err-not-authorized)
        (asserts! (not (is-user-blacklisted user)) err-blacklisted)
        
        (map-set user-profiles
            user
            (merge current-profile {status: new-status})
        )
        (ok true)
    )
)

(define-constant err-recovery-not-found (err u401))
(define-constant err-recovery-exists (err u402))
(define-constant err-invalid-recovery (err u403))
(define-constant err-recovery-pending (err u404))
(define-constant err-recovery-cooldown (err u405))

(define-constant recovery-timelock u144)

(define-map recovery-addresses { owner: principal, recovery-address: principal } { added-at: uint, is-active: bool })
(define-map recovery-requests principal { new-owner: principal, requested-at: uint, requested-by: principal })
(define-map recovery-address-count principal uint)

(define-read-only (get-recovery-address-count (owner principal))
    (default-to u0 (map-get? recovery-address-count owner))
)

(define-read-only (is-recovery-address (owner principal) (recovery-address principal))
    (default-to false (get is-active (map-get? recovery-addresses {owner: owner, recovery-address: recovery-address})))
)

(define-read-only (get-recovery-request (owner principal))
    (ok (map-get? recovery-requests owner))
)

(define-read-only (can-execute-recovery (owner principal))
    (match (map-get? recovery-requests owner)
        request (>= (- stacks-block-height (get requested-at request)) recovery-timelock)
        false
    )
)

(define-public (add-recovery-address (recovery-address principal))
    (let
        (
            (owner tx-sender)
        )
        (asserts! (not (is-eq owner recovery-address)) err-invalid-recovery)
        (asserts! (< (get-recovery-address-count owner) u5) err-invalid-recovery)
        (asserts! (is-none (map-get? recovery-addresses {owner: owner, recovery-address: recovery-address})) err-recovery-exists)
        
        (map-set recovery-addresses
            {owner: owner, recovery-address: recovery-address}
            {added-at: stacks-block-height, is-active: true}
        )
        
        (map-set recovery-address-count owner (+ (get-recovery-address-count owner) u1))
        (ok true)
    )
)

(define-public (remove-recovery-address (recovery-address principal))
    (let
        (
            (owner tx-sender)
        )
        (asserts! (is-some (map-get? recovery-addresses {owner: owner, recovery-address: recovery-address})) err-recovery-not-found)
        
        (map-delete recovery-addresses {owner: owner, recovery-address: recovery-address})
        (map-set recovery-address-count owner (- (get-recovery-address-count owner) u1))
        (ok true)
    )
)

(define-public (initiate-recovery (owner principal))
    (let
        (
            (recovery-address tx-sender)
        )
        (asserts! (is-recovery-address owner recovery-address) err-not-authorized)
        (asserts! (is-none (map-get? recovery-requests owner)) err-recovery-pending)
        
        (map-set recovery-requests
            owner
            {
                new-owner: recovery-address,
                requested-at: stacks-block-height,
                requested-by: recovery-address
            }
        )
        (ok true)
    )
)

(define-public (execute-recovery (old-owner principal))
    (let
        (
            (recovery-address tx-sender)
            (request (unwrap! (map-get? recovery-requests old-owner) err-recovery-not-found))
            (user-profile (unwrap! (map-get? user-profiles old-owner) err-not-registered))
        )
        (asserts! (is-eq recovery-address (get requested-by request)) err-not-authorized)
        (asserts! (can-execute-recovery old-owner) err-recovery-cooldown)
        
        (map-delete user-profiles old-owner)
        (map-set user-profiles
            recovery-address
            user-profile
        )
        
        (map-set usernames
            {username: (get username user-profile)}
            {owner: recovery-address}
        )
        
        (map-delete recovery-requests old-owner)
        (ok true)
    )
)

(define-public (cancel-recovery)
    (let
        (
            (owner tx-sender)
        )
        (asserts! (is-some (map-get? recovery-requests owner)) err-recovery-not-found)
        
        (map-delete recovery-requests owner)
        (ok true)
    )
)
