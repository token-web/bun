# Security Specification — Lost & Found Ledger (`/lost_items/{itemId}`)

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` must have a valid document ID (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
2. Every document must contain strictly the exact 6 required keys (`itemName`, `category`, `foundLocation`, `status`, `createdAt`, `updatedAt`) with no extra shadow fields.
3. `itemName` (1..80 chars), `category` (1..40 chars), and `foundLocation` (1..80 chars) must be non-empty trimmed strings within volumetric limits.
4. On `create`, `status` must strictly equal `'보관중'`, and both `createdAt` and `updatedAt` must equal `request.time`.
5. On `update`, only `status` and `updatedAt` may change (`affectedKeys().hasOnly(['status', 'updatedAt'])`), `createdAt`, `itemName`, `category`, and `foundLocation` are immutable, `existing().status` must be `'보관중'`, `incoming().status` must be `'반환완료'` (one-way terminal state lock), and `incoming().updatedAt == request.time`.
6. Client-side `delete` is denied so custody records cannot be silently erased.
7. No PII (emails, phone numbers, addresses, user IDs) is stored in `/lost_items`.

## 2. Adversarial Test Payloads ("Dirty Dozen")
1. **Oversized Document ID**: `itemId` > 128 chars -> `PERMISSION_DENIED`.
2. **Invalid Document ID characters**: `itemId` containing `/` or spaces -> `PERMISSION_DENIED`.
3. **Shadow Field Injection on Create**: Extra key `isAdmin: true` -> `PERMISSION_DENIED`.
4. **Missing Required Field on Create**: Missing `foundLocation` -> `PERMISSION_DENIED`.
5. **Empty String Field**: `itemName: ""` -> `PERMISSION_DENIED`.
6. **Oversized String ("Denial of Wallet")**: `itemName` length 500 chars -> `PERMISSION_DENIED`.
7. **Invalid Initial Status**: Create with `status: "반환완료"` -> `PERMISSION_DENIED`.
8. **Spoofed Client Timestamp on Create**: `createdAt` != `request.time` -> `PERMISSION_DENIED`.
9. **Immutable Field Tampering on Update**: Modifying `itemName` or `createdAt` during return -> `PERMISSION_DENIED`.
10. **Terminal State Reversal**: Updating a document whose `existing().status == "반환완료"` -> `PERMISSION_DENIED`.
11. **Shadow Field Injection on Update**: Updating `status` while adding `notes: "x"` -> `PERMISSION_DENIED`.
12. **Unauthorized Delete**: Calling `deleteDoc` on `/lost_items/{itemId}` -> `PERMISSION_DENIED`.
