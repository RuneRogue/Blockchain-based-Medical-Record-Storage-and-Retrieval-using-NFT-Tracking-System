# Blockchain-based Medical Record Storage and Retrieval using NFT Tracking System

## Overview

This project implements a sophisticated, blockchain-based medical record management system using NFTs (Non-Fungible Tokens) to provide secure, tamper-resistant, and patient-controlled medical data storage. The system leverages the Ethereum blockchain to ensure data integrity while maintaining patient privacy through encryption and controlled access mechanisms.

## MRNFT Smart Contract Documentation

### Contract Description

The `AdvancedMedicalRecordNFT` contract is a comprehensive medical record management system that combines the power of ERC-721 NFTs with advanced access control, upgradeability, and security features. Each patient receives a unique, soulbound NFT that represents their medical identity and serves as the root of their medical record chain.

### Key Features

#### 🔒 **Soulbound Token Architecture**
- Patients receive non-transferable ERC-721 tokens representing their medical identity
- Soulbound nature prevents unauthorized token transfers while maintaining patient ownership
- Transfers can be enabled/disabled by administrators for emergency situations

#### 🏥 **Role-Based Access Control**
The contract implements four distinct roles with specific permissions:
- **HOSPITAL_ADMIN_ROLE**: Full system administration, can mint records and override permissions
- **DOCTOR_ROLE**: Can add medical events to records (with patient permission)
- **LAB_ROLE**: Can add laboratory results and test data (with patient permission)
- **RESEARCHER_ROLE**: Research access (implementation depends on specific requirements)

#### 📋 **Medical Record Structure**
Each NFT contains:
```solidity
struct MedicalRecord {
    string recordType;     // e.g., "General", "Cardiology", "Oncology"
    string encryptedCid;   // Encrypted IPFS CID for patient metadata
    address patient;       // NFT owner (patient address)
    uint256 timestamp;     // Record creation time
    bool active;           // Record status (active/revoked)
}
```

#### 🔗 **Tamper-Resistant Event Chain**
Medical events are stored in a blockchain-like structure with:
```solidity
struct MedicalEvent {
    string title;          // Event description (e.g., "Diagnosis: Type II Diabetes")
    string encryptedCid;   // Encrypted IPFS CID for detailed medical files
    address actor;         // Doctor/lab who added the event
    uint256 timestamp;     // Event timestamp
    bytes32 prevHash;      // Hash chain for tamper detection
}
```

#### 🔐 **Granular Permission System**
- **View Permissions**: Patients can grant/revoke viewing access to specific individuals
- **Doctor Permissions**: Patients control which doctors can add events to their records
- **Emergency Revocation**: Patients can immediately revoke access to all their records

#### 📊 **Comprehensive Audit Trail**
Access logs track every interaction with medical records:
```solidity
struct AccessEvent {
    address viewer;        // Who accessed the record
    uint256 timestamp;     // When the access occurred
    string purpose;        // Stated purpose for access
    bytes32 prevHash;      // Hash chain for audit integrity
}
```

### Core Functions

#### **Record Management**

**`mintPatientRecord(address patient, string recordType, string encryptedCid)`**
- Creates a new medical record NFT for a patient
- Only callable by hospital administrators
- Establishes the patient as the NFT owner

**`updateRootEncryptedCid(uint256 tokenId, string newEncryptedCid)`**
- Updates the encrypted IPFS CID for root patient metadata
- Callable by patient or hospital admin
- Useful for metadata rotation or migration

#### **Medical Event Management**

**`addMedicalEvent(uint256 tokenId, string title, string encryptedCid)`**
- Adds a new medical event to a patient's record
- Implements hash chaining for tamper resistance
- Requires appropriate role and per-record permissions

**`getMedicalHistory(uint256 tokenId)`**
- Retrieves complete medical event history
- Only accessible by patient or hospital admin
- Returns array of all medical events

#### **Permission Management**

**`grantViewPermission(uint256 tokenId, address viewer)`**
- Grants viewing access to specific addresses
- Callable by patient or hospital admin

**`revokeViewPermission(uint256 tokenId, address viewer)`**
- Revokes viewing access from specific addresses

**`grantDoctorPermission(uint256 tokenId, address doctor)`**
- Grants doctors permission to add events to records

**`revokeDoctorPermission(uint256 tokenId, address doctor)`**
- Revokes doctor's permission to modify records

#### **Data Access**

**`accessRecord(uint256 tokenId, string purpose)`**
- Accesses patient record metadata
- Logs access for audit purposes
- Enforces permission checks

**`getAccessLogs(uint256 tokenId)`**
- Retrieves complete access audit trail
- Only accessible by patient or hospital admin

#### **Emergency Functions**

**`emergencyRevokeAll(uint256[] tokenIds)`**
- Allows patients to immediately deactivate their records
- Useful in privacy breach scenarios
- Only callable by record owner

### Security Features

#### 🛡️ **Tamper Resistance**
- Hash chaining prevents unauthorized modification of medical events
- Each event references the hash of the previous event
- Any tampering breaks the chain and is detectable

#### 🔐 **Encryption Integration**
- Medical data stored as encrypted IPFS CIDs
- On-chain storage limited to metadata and access control
- Sensitive data remains off-chain but verifiable

#### 🚫 **Reentrancy Protection**
- Critical functions protected with OpenZeppelin's ReentrancyGuard
- Prevents reentrancy attacks during sensitive operations

#### ⬆️ **Upgradeability**
- UUPS (Universal Upgradeable Proxy Standard) implementation
- Allows contract improvements while preserving data
- Upgrade authorization restricted to admin roles

### Technical Architecture

#### **Inheritance Structure**
```
AdvancedMedicalRecordNFT
├── Initializable (OZ)
├── ERC721 (OZ)
├── AccessControl (OZ)
├── ReentrancyGuard (OZ)
└── UUPSUpgradeable (OZ)
```

#### **Data Storage Patterns**
- **On-chain**: Access control, metadata hashes, audit trails
- **Off-chain**: Encrypted medical files stored on IPFS
- **Hybrid**: Encrypted CIDs bridge on-chain and off-chain data

#### **Gas Optimization**
- Efficient storage patterns to minimize gas costs
- Batch operations for multiple record management
- Optimized data structures for common operations

### Events

The contract emits comprehensive events for all major operations:
- `RecordCreated`: New patient record minted
- `MedicalEventAdded`: New medical event appended
- `GrantView`/`RevokeView`: Permission changes
- `GrantDoctor`/`RevokeDoctor`: Doctor permission changes
- `RecordAccessed`: Audit trail for data access
- `EmergencyRevocation`: Emergency record deactivation

### Use Cases

#### **Patient Scenarios**
- Control who can view medical records
- Grant temporary access to new healthcare providers
- Maintain comprehensive medical history across providers
- Emergency medical information access

#### **Healthcare Provider Scenarios**
- Secure, verified medical history access
- Collaborative care with permission-based data sharing
- Immutable medical event documentation
- Compliance with healthcare data regulations

#### **Administrative Scenarios**
- Hospital-wide medical record management
- Regulatory compliance and audit trails
- Emergency access protocols
- System upgrades and maintenance

### Integration Guidelines

#### **Frontend Integration**
- Use Web3 libraries (ethers.js, web3.js) for contract interaction
- Implement IPFS client for encrypted data storage/retrieval
- Design permission management UI for patients
- Create audit trail visualization for transparency

#### **Backend Integration**
- Implement encryption/decryption services for IPFS data
- Create indexing services for efficient data queries
- Develop notification systems for permission changes
- Implement backup and disaster recovery procedures

### Deployment Considerations

#### **Network Requirements**
- Compatible with Ethereum mainnet and testnets
- Supports Layer 2 solutions for cost efficiency
- Requires IPFS infrastructure for off-chain storage

#### **Security Recommendations**
- Multi-signature wallets for admin roles
- Regular security audits of contract upgrades
- Monitoring systems for unusual access patterns
- Backup strategies for encrypted data keys

This advanced medical record NFT system provides a foundation for secure, patient-controlled healthcare data management while maintaining the transparency and immutability benefits of blockchain technology.