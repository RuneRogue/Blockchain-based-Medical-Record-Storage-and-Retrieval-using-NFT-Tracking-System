// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts/utils/Counters.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/**
 * @title AdvancedMedicalRecordNFT
 * @dev Upgradeable, Access-controlled, NFT-based Medical Record System
 * - Each patient gets an ERC-721 soulbound token (patient identity / root record)
 * - Medical events are appended to the tokenId's history (on-chain meta + encrypted CID to off-chain files)
 * - Patients can grant/revoke viewing and per-record doctor update permissions
 * - Tamper-resistant event chain using prevHash
 * - UUPS upgradable (via proxy) using OZ v5 utilities
 */
contract AdvancedMedicalRecordNFT is Initializable, ERC721, AccessControl, ReentrancyGuard, UUPSUpgradeable {
    using Counters for Counters.Counter;
    Counters.Counter private _tokenIds;

    // Roles
    bytes32 public constant HOSPITAL_ADMIN_ROLE = keccak256("HOSPITAL_ADMIN_ROLE");
    bytes32 public constant DOCTOR_ROLE = keccak256("DOCTOR_ROLE");
    bytes32 public constant LAB_ROLE = keccak256("LAB_ROLE");
    bytes32 public constant RESEARCHER_ROLE = keccak256("RESEARCHER_ROLE");

    // When false (default) tokens are soulbound (no transfers)
    bool public transfersAllowed;

    // Core record metadata
    struct MedicalRecord {
        string recordType;     // e.g. "General", "Cardiology", etc.
        string encryptedCid;   // Encrypted IPFS CID for root metadata (patient-level)
        address patient;       // NFT owner (patient)
        uint256 timestamp;     // creation time
        bool active;           // active / revoked
    }
    mapping(uint256 => MedicalRecord) public records;

    // Per-record (tokenId) viewing permissions (patient -> viewer -> allowed)
    // For view permission we'll keep per-token mapping: recordViewPermission[tokenId][viewer]
    mapping(uint256 => mapping(address => bool)) public recordViewPermission;

    // Per-record doctor update permissions: recordDoctorPermission[tokenId][doctor]
    mapping(uint256 => mapping(address => bool)) public recordDoctorPermission;

    // Medical event appended to a record (small indexable info on-chain + encrypted CID for detailed file)
    struct MedicalEvent {
        string title;          // e.g., "Diagnosis: Type II Diabetes"
        string encryptedCid;   // encrypted IPFS CID for detailed report/prescription
        address actor;         // doctor or lab who added this event
        uint256 timestamp;
        bytes32 prevHash;      // chain pointer for tamper resistance
    }
    // tokenId => events
    mapping(uint256 => MedicalEvent[]) private _medicalHistory;

    // Access logs (who viewed the record)
    struct AccessEvent {
        address viewer;
        uint256 timestamp;
        string purpose;
        bytes32 prevHash;
    }
    mapping(uint256 => AccessEvent[]) private _accessLogs;

    // Events
    event RecordCreated(uint256 indexed tokenId, address indexed patient, string encryptedCid, string recordType);
    event MedicalEventAdded(uint256 indexed tokenId, uint256 indexed eventIndex, address indexed actor, string title, string encryptedCid, bytes32 prevHash);
    event GrantView(uint256 indexed tokenId, address indexed viewer);
    event RevokeView(uint256 indexed tokenId, address indexed viewer);
    event GrantDoctor(uint256 indexed tokenId, address indexed doctor);
    event RevokeDoctor(uint256 indexed tokenId, address indexed doctor);
    event RecordRevoked(uint256 indexed tokenId);
    event EmergencyRevocation(address indexed patient);
    event RecordAccessed(uint256 indexed tokenId, address indexed viewer, string purpose, bytes32 prevHash);
    event TransfersAllowedToggled(bool allowed);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() ERC721("MedicalRecordNFT", "MRNFT") {
        _disableInitializers();
    }

    /**
     * @dev initialize must be called when deploying via proxy
     * @param admin address to receive DEFAULT_ADMIN_ROLE and initial control
     */
    function initialize(address admin) public initializer {
        require(admin != address(0), "invalid admin");
        _grantRole(DEFAULT_ADMIN_ROLE, admin);

        // optionally grant HOSPITAL_ADMIN_ROLE to deployer/admin as starting point
        _grantRole(HOSPITAL_ADMIN_ROLE, admin);

        transfersAllowed = false;
    }

    // UUPS: restrict upgrades to DEFAULT_ADMIN_ROLE (or HOSPITAL_ADMIN_ROLE if you prefer)
    function _authorizeUpgrade(address) internal override onlyRole(DEFAULT_ADMIN_ROLE) {}

    // ----------------------------
    // Core operations (mint / append / view)
    // ----------------------------

    /**
     * @notice Mint a new patient record NFT (soulbound)
     * @dev Only HOSPITAL_ADMIN_ROLE can mint. patient becomes owner.
     * @param patient address of patient
     * @param recordType short label for patient or record category
     * @param encryptedCid encrypted IPFS CID for patient root metadata
     */
    function mintPatientRecord(address patient, string memory recordType, string memory encryptedCid)
        external
        onlyRole(HOSPITAL_ADMIN_ROLE)
        nonReentrant
        returns (uint256)
    {
        require(patient != address(0), "invalid patient");
        _tokenIds.increment();
        uint256 tokenId = _tokenIds.current();

        _safeMint(patient, tokenId);

        records[tokenId] = MedicalRecord({
            recordType: recordType,
            encryptedCid: encryptedCid,
            patient: patient,
            timestamp: block.timestamp,
            active: true
        });

        emit RecordCreated(tokenId, patient, encryptedCid, recordType);
        return tokenId;
    }

    /**
     * @notice Grant a viewer permission to view a specific tokenId (patient or hospital admin)
     */
    function grantViewPermission(uint256 tokenId, address viewer) external {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or hospital admin");
        require(viewer != address(0), "invalid viewer");
        recordViewPermission[tokenId][viewer] = true;
        emit GrantView(tokenId, viewer);
    }

    /**
     * @notice Revoke view permission
     */
    function revokeViewPermission(uint256 tokenId, address viewer) external {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or hospital admin");
        recordViewPermission[tokenId][viewer] = false;
        emit RevokeView(tokenId, viewer);
    }

    /**
     * @notice Grant a doctor permission to append events to a record
     * @dev Can be done by patient or hospital admin
     */
    function grantDoctorPermission(uint256 tokenId, address doctor) external {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        require(doctor != address(0), "invalid doctor");
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or hospital admin");
        recordDoctorPermission[tokenId][doctor] = true;
        emit GrantDoctor(tokenId, doctor);
    }

    /**
     * @notice Revoke doctor permission
     */
    function revokeDoctorPermission(uint256 tokenId, address doctor) external {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or hospital admin");
        recordDoctorPermission[tokenId][doctor] = false;
        emit RevokeDoctor(tokenId, doctor);
    }

    /**
     * @notice Add a medical event to the patient's record
     * @dev Only caller with DOCTOR_ROLE or LAB_ROLE or HOSPITAL_ADMIN_ROLE and explicit per-record permission can add.
     * - HOSPITAL_ADMIN_ROLE can add without per-record doctor permission
     * - DOCTOR_ROLE/LAB_ROLE must have per-record permission (granted by patient or admin)
     * @param tokenId the token representing patient
     * @param title short title (diagnosis / prescription)
     * @param encryptedCid encrypted IPFS CID with full report
     */
    function addMedicalEvent(uint256 tokenId, string memory title, string memory encryptedCid)
        external
        nonReentrant
    {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        require(records[tokenId].active, "record revoked");

        bool isHospitalAdmin = hasRole(HOSPITAL_ADMIN_ROLE, msg.sender);
        bool isDoctorOrLab = hasRole(DOCTOR_ROLE, msg.sender) || hasRole(LAB_ROLE, msg.sender);

        // Only hospital admin OR a doctor/lab with per-record permission can add
        if (isHospitalAdmin) {
            // allowed
        } else if (isDoctorOrLab) {
            require(recordDoctorPermission[tokenId][msg.sender], "doctor not permitted for this record");
        } else {
            revert("only hospital admin or permitted doctor/lab");
        }

        // compute prevHash (chain)
        bytes32 prevHash = bytes32(0);
        uint256 len = _medicalHistory[tokenId].length;
        if (len > 0) {
            MedicalEvent storage last = _medicalHistory[tokenId][len - 1];
            prevHash = keccak256(abi.encodePacked(last.title, last.encryptedCid, last.actor, last.timestamp, last.prevHash));
        }

        // append
        _medicalHistory[tokenId].push(MedicalEvent({
            title: title,
            encryptedCid: encryptedCid,
            actor: msg.sender,
            timestamp: block.timestamp,
            prevHash: prevHash
        }));

        uint256 newIndex = _medicalHistory[tokenId].length - 1;
        emit MedicalEventAdded(tokenId, newIndex, msg.sender, title, encryptedCid, prevHash);
    }

    /**
     * @notice Access a record's root metadata (encryptedCid + basic metadata)
     * - Only patient (owner) or viewers with permission can access
     * - Access is logged
     */
    function accessRecord(uint256 tokenId, string memory purpose) external returns (MedicalRecord memory) {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        MedicalRecord memory rec = records[tokenId];
        require(rec.active, "record revoked");

        // allowed if owner or permission granted
        if (msg.sender != rec.patient) {
            require(recordViewPermission[tokenId][msg.sender] || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "not authorized to view");
        }

        // compute prev hash from last access log
        bytes32 prevHash = bytes32(0);
        uint256 len = _accessLogs[tokenId].length;
        if (len > 0) {
            AccessEvent storage last = _accessLogs[tokenId][len - 1];
            prevHash = keccak256(abi.encodePacked(last.viewer, last.timestamp, last.purpose, last.prevHash));
        }

        _accessLogs[tokenId].push(AccessEvent({
            viewer: msg.sender,
            timestamp: block.timestamp,
            purpose: purpose,
            prevHash: prevHash
        }));

        emit RecordAccessed(tokenId, msg.sender, purpose, prevHash);
        return rec;
    }

    /**
     * @notice Get full medical history array for a tokenId
     * @dev Only token owner (patient) or hospital admin can read full on-chain history
     */
    function getMedicalHistory(uint256 tokenId) external view returns (MedicalEvent[] memory) {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        require(ownerOf(tokenId) == msg.sender || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or admin");
        return _medicalHistory[tokenId];
    }

    /**
     * @notice Get access logs for a tokenId (only patient or hospital admin)
     */
    function getAccessLogs(uint256 tokenId) external view returns (AccessEvent[] memory) {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        require(ownerOf(tokenId) == msg.sender || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or admin");
        return _accessLogs[tokenId];
    }

    /**
     * @notice Emergency revoke one or more records (patient)
     */
    function emergencyRevokeAll(uint256[] memory tokenIds) external {
        for (uint256 i = 0; i < tokenIds.length; i++) {
            uint256 t = tokenIds[i];
            require(_ownerOf(t) != address(0), "token not exist");
            require(ownerOf(t) == msg.sender, "not owner");
            records[t].active = false;
            emit RecordRevoked(t);
        }
        emit EmergencyRevocation(msg.sender);
    }

    // ----------------------------
    // Soulbound transfer control (OZ v5 uses _update hook)
    // ----------------------------

    /**
     * @dev Intercept internal update to prevent transfers when transfersAllowed == false
     * OZ v5 ERC721 exposes different internal hooks - override _update (signature below)
     * Note: `auth` here is the address authorized for an operation (per OZ v5 internals)
     */
    function _update(address to, uint256 tokenId, address auth)
        internal
        override
        returns (address)
    {
        // when minting: auth == address(0) and to != address(0) (allow)
        // when burning: to == address(0) (allow)
        // when transferring: auth != address(0) && to != address(0)
        if (!transfersAllowed && to != address(0) && auth != address(0)) {
            revert("transfers disabled - soulbound");
        }
        return super._update(to, tokenId, auth);
    }

    /**
     * @notice Toggle transfersAllowed (admin-only)
     * @dev Use carefully; toggling allows transfers for all tokens
     */
    function setTransfersAllowed(bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        transfersAllowed = allowed;
        emit TransfersAllowedToggled(allowed);
    }

    // ----------------------------
    // Interface / supports
    // ----------------------------

    function supportsInterface(bytes4 interfaceId)
        public
        view
        virtual
        override(ERC721, AccessControl)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }

    // ----------------------------
    // Administrative helpers
    // ----------------------------

    /**
     * @notice Update root encrypted CID for a token (patient or hospital admin)
     * @dev Useful when root metadata moved/rotated. Keeps previous events intact.
     */
    function updateRootEncryptedCid(uint256 tokenId, string memory newEncryptedCid) external {
        require(_ownerOf(tokenId) != address(0), "token not exist");
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || hasRole(HOSPITAL_ADMIN_ROLE, msg.sender), "only patient or admin");
        records[tokenId].encryptedCid = newEncryptedCid;
    }

    /**
     * @notice Convenience: check if a given viewer has view permission for tokenId
     */
    function canView(uint256 tokenId, address viewer) external view returns (bool) {
        if (viewer == ownerOf(tokenId)) return true;
        if (hasRole(HOSPITAL_ADMIN_ROLE, viewer)) return true;
        return recordViewPermission[tokenId][viewer];
    }

    /**
     * @notice Convenience: check if a doctor can add to a given record
     */
    function canDoctorAdd(uint256 tokenId, address doctor) external view returns (bool) {
        if (hasRole(HOSPITAL_ADMIN_ROLE, doctor)) return true;
        if (!(hasRole(DOCTOR_ROLE, doctor) || hasRole(LAB_ROLE, doctor))) return false;
        return recordDoctorPermission[tokenId][doctor];
    }
}
