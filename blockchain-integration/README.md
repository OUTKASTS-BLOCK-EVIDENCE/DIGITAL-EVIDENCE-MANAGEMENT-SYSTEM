# Blockchain Integration – Digital Evidence Management System

## Project Contribution

This folder contains the blockchain backend integration developed for the Digital Evidence Management System (DEMS).

## Technologies
- Python
- Solidity
- Hardhat
- Web3.py
- Ethereum-compatible local blockchain
- SQLite

## Implemented Features
1. Smart contract for digital evidence registration.
2. Blockchain storage of evidence identifiers and SHA-256 hashes.
3. Evidence integrity verification against blockchain records.
4. Authorized-user management.
5. Blockchain-based custody transfers.
6. Cryptographic chain of custody using event hashes.
7. Backend integration between Python and the smart contract.

## Main Components
- `EvidenceManagement.sol` – Smart contract.
- `blockchain_service.py` – Python blockchain connection and transaction services.
- `integrity.py` – File, blockchain and custody-chain verification.
- `custody.py` – Cryptographic custody-event management.
- `deployment.json` – Contract deployment configuration.

## Development Environment
The project was developed and tested using a local Hardhat blockchain network.
