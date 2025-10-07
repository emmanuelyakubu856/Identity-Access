# 🆔 Decentralized Username Registration Smart Contract

A Stacks blockchain smart contract for managing unique usernames and user identities in a decentralized way.

## ✨ Features

- 📝 Register unique usernames
- 👤 User profiles with status messages
- 🔄 Update user status
- ⚫ Blacklist management
- 👮 Admin controls
- 🔒 Registration toggle
- 📊 User statistics

## 🚀 Usage

### Register a Username
```clarity
(contract-call? .identity-access register-username "satoshi" "Busy building Bitcoin")
```

### Update Status
```clarity
(contract-call? .identity-access update-status "Working on STX")
```

### Check Username Availability
```clarity
(contract-call? .identity-access is-username-taken "satoshi")
```

### Get User Profile
```clarity
(contract-call? .identity-access get-user-profile tx-sender)
```

## 🔑 Admin Functions

### Blacklist User
```clarity
(contract-call? .identity-access blacklist-user user-address)
```

### Toggle Registration
```clarity
(contract-call? .identity-access toggle-registration)
```

## 🛠️ Technical Details

- Maximum username length: 50 characters
- Maximum status length: 100 characters
- ASCII characters only
- One username per address

## ⚠️ Requirements

- Clarinet
- Stacks Wallet
```

Git commit message:
```
feat: implement decentralized username registration system with profile management
```

PR Title:
```
✨ Add Identity & Access Management Smart Contract
```

PR Description:
```
This PR introduces a new smart contract for decentralized identity management on Stacks.

Key additions:
- Username registration system with uniqueness checks
- User profiles with customizable status
- Administrative controls for platform management
- Blacklist functionality for security
- Registration toggle for controlled growth
- Complete user statistics tracking

The implementation focuses on simplicity while maintaining security and scalability.

Testing completed:
- ✅ Username registration
- ✅ Profile updates
- ✅ Admin functions
- ✅ Error handling

