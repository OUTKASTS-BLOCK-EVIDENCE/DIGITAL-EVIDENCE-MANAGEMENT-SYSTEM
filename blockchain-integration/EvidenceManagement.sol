
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract EvidenceManagement {

    // The person who deploys the contract is the administrator.
    address public admin;

    // Only authorized investigators can use the system.
    mapping(address => bool) public authorizedUsers;

    enum ActionType {
        REGISTERED,
        CUSTODY_TRANSFERRED,
        ACCESSED,
        ANALYZED
    }

    struct Evidence {
        bytes32 evidenceId;
        bytes32 evidenceHash;
        address registeredBy;
        address currentCustodian;
        uint256 registeredAt;
        bool exists;
    }

    struct CustodyRecord {
        ActionType action;
        address actor;
        address from;
        address to;
        uint256 timestamp;
        bytes32 detailsHash;
    }

    // Evidence ID => Evidence information.
    mapping(bytes32 => Evidence) private evidenceRecords;

    // Evidence ID => Complete activity history.
    mapping(bytes32 => CustodyRecord[]) private evidenceHistory;

    event UserAuthorizationChanged(
        address indexed user,
        bool authorized
    );

    event EvidenceRegistered(
        bytes32 indexed evidenceId,
        bytes32 evidenceHash,
        address indexed registeredBy,
        uint256 timestamp
    );

    event CustodyTransferred(
        bytes32 indexed evidenceId,
        address indexed from,
        address indexed to,
        uint256 timestamp
    );

    event EvidenceAccessed(
        bytes32 indexed evidenceId,
        address indexed accessedBy,
        uint256 timestamp
    );

    event EvidenceAnalyzed(
        bytes32 indexed evidenceId,
        address indexed analyzedBy,
        bytes32 detailsHash,
        uint256 timestamp
    );

    modifier onlyAdmin() {
        require(msg.sender == admin, "Only admin can perform this action");
        _;
    }

    modifier onlyAuthorized() {
        require(authorizedUsers[msg.sender], "User is not authorized");
        _;
    }

    constructor() {
        admin = msg.sender;
        authorizedUsers[msg.sender] = true;
    }

    // Administrator authorizes or removes an investigator.
    function setAuthorizedUser(
        address user,
        bool status
    ) external onlyAdmin {
        require(user != address(0), "Invalid user address");

        authorizedUsers[user] = status;

        emit UserAuthorizationChanged(user, status);
    }

    // Register new digital evidence.
    function registerEvidence(
        bytes32 evidenceId,
        bytes32 evidenceHash
    ) external onlyAuthorized {

        require(evidenceId != bytes32(0), "Invalid evidence ID");
        require(evidenceHash != bytes32(0), "Invalid evidence hash");
        require(!evidenceRecords[evidenceId].exists, "Evidence already registered");

        evidenceRecords[evidenceId] = Evidence({
            evidenceId: evidenceId,
            evidenceHash: evidenceHash,
            registeredBy: msg.sender,
            currentCustodian: msg.sender,
            registeredAt: block.timestamp,
            exists: true
        });

        evidenceHistory[evidenceId].push(
            CustodyRecord({
                action: ActionType.REGISTERED,
                actor: msg.sender,
                from: address(0),
                to: msg.sender,
                timestamp: block.timestamp,
                detailsHash: bytes32(0)
            })
        );

        emit EvidenceRegistered(
            evidenceId,
            evidenceHash,
            msg.sender,
            block.timestamp
        );
    }

    // Transfer evidence custody to another authorized investigator.
    function transferCustody(
        bytes32 evidenceId,
        address newCustodian
    ) external onlyAuthorized {

        require(evidenceRecords[evidenceId].exists, "Evidence does not exist");
        require(
            evidenceRecords[evidenceId].currentCustodian == msg.sender,
            "Only current custodian can transfer"
        );
        require(authorizedUsers[newCustodian], "New custodian is not authorized");
        require(newCustodian != msg.sender, "Already the custodian");

        evidenceRecords[evidenceId].currentCustodian = newCustodian;

        evidenceHistory[evidenceId].push(
            CustodyRecord({
                action: ActionType.CUSTODY_TRANSFERRED,
                actor: msg.sender,
                from: msg.sender,
                to: newCustodian,
                timestamp: block.timestamp,
                detailsHash: bytes32(0)
            })
        );

        emit CustodyTransferred(
            evidenceId,
            msg.sender,
            newCustodian,
            block.timestamp
        );
    }

    // Record an investigator accessing evidence.
    function recordAccess(
        bytes32 evidenceId,
        bytes32 detailsHash
    ) external onlyAuthorized {

        require(evidenceRecords[evidenceId].exists, "Evidence does not exist");

        evidenceHistory[evidenceId].push(
            CustodyRecord({
                action: ActionType.ACCESSED,
                actor: msg.sender,
                from: address(0),
                to: address(0),
                timestamp: block.timestamp,
                detailsHash: detailsHash
            })
        );

        emit EvidenceAccessed(
            evidenceId,
            msg.sender,
            block.timestamp
        );
    }

    // Record an analysis activity.
    function recordAnalysis(
        bytes32 evidenceId,
        bytes32 detailsHash
    ) external onlyAuthorized {

        require(evidenceRecords[evidenceId].exists, "Evidence does not exist");

        evidenceHistory[evidenceId].push(
            CustodyRecord({
                action: ActionType.ANALYZED,
                actor: msg.sender,
                from: address(0),
                to: address(0),
                timestamp: block.timestamp,
                detailsHash: detailsHash
            })
        );

        emit EvidenceAnalyzed(
            evidenceId,
            msg.sender,
            detailsHash,
            block.timestamp
        );
    }

    // Verify submitted evidence hash against the original registered hash.
    function verifyEvidence(
        bytes32 evidenceId,
        bytes32 submittedHash
    ) external view returns (bool) {

        require(evidenceRecords[evidenceId].exists, "Evidence does not exist");

        return evidenceRecords[evidenceId].evidenceHash == submittedHash;
    }

    // Retrieve basic evidence information.
    function getEvidence(
        bytes32 evidenceId
    ) external view returns (
        bytes32,
        bytes32,
        address,
        address,
        uint256
    ) {

        require(evidenceRecords[evidenceId].exists, "Evidence does not exist");

        Evidence memory item = evidenceRecords[evidenceId];

        return (
            item.evidenceId,
            item.evidenceHash,
            item.registeredBy,
            item.currentCustodian,
            item.registeredAt
        );
    }

    // Retrieve the complete activity history.
    function getEvidenceHistory(
        bytes32 evidenceId
    ) external view returns (CustodyRecord[] memory) {

        require(evidenceRecords[evidenceId].exists, "Evidence does not exist");

        return evidenceHistory[evidenceId];
    }
}
