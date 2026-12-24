# Digital Evidence Management System (DEMS)

**A secure, structured platform for managing digital evidence throughout the forensic investigation lifecycle.**

## Overview

The Digital Evidence Management System (DEMS) is a digital evidence management platform designed to support the collection, registration, preservation, examination, documentation and presentation of digital evidence.

The system provides a structured workflow connecting investigators, forensic examiners and prosecutors, helping maintain accountability and traceability throughout the handling of digital evidence.

It incorporates cryptographic hashing, chain-of-custody records, forensic examination documentation, report versioning and prosecutor review workflows.

This project is being developed as an undergraduate Computer Security and Forensics project.

## The Problem

Digital evidence is increasingly important in criminal investigations and corporate security incidents. However, managing digital evidence presents several challenges:

- Maintaining evidence integrity throughout an investigation.
- Recording every transfer and access to evidence.
- Preventing unauthorized or undocumented modifications.
- Documenting forensic examination procedures and findings.
- Maintaining accountability between investigators, examiners and prosecutors.
- Preparing consistent documentation for legal proceedings.

DEMS aims to address these challenges through a centralized and structured digital evidence management workflow.

## Key Features

### 1. Case and Evidence Management
- Create and manage investigation cases.
- Register digital evidence against cases.
- Record evidence details and relevant metadata.
- Associate evidence with responsible investigators.

### 2. Evidence Integrity Verification
- Generate SHA-256 cryptographic hashes.
- Record evidence integrity information.
- Verify evidence against its recorded hash.
- Maintain integrity verification records.

### 3. Chain of Custody
- Record evidence handling events.
- Track evidence transfers and access.
- Maintain chronological custody records.
- Use cryptographic hash linking to help detect unauthorized changes to custody records.

### 4. Forensic Examination
- Assign examinations to forensic examiners.
- Record examination scope, objectives, methods, tools and procedures.
- Document forensic findings.
- Record examination completion.

### 5. Forensic Report Management
- Generate forensic examination reports.
- Maintain report versions.
- Allow examiners to revise reports following prosecutor feedback.
- Submit reports for prosecutor review.

### 6. Prosecutor Review
- Review submitted forensic reports.
- Approve reports or request revisions.
- Maintain review history and feedback.
- Track report approval and revision status.

### 7. Court Documentation
- Generate case evidence reports.
- Compile evidence registers, custody history and forensic examination information.
- Generate Section 106B electronic evidence certificate templates.
- Include relevant evidence integrity and verification information.

**Important:** Generated certificates are documentation templates. They do not independently establish legal admissibility or replace verification and signature by the responsible person required under the applicable law. The court determines admissibility and evidential weight.

## System Workflow

The system follows a structured investigation workflow:

1. **Investigator:** Creates a case and registers digital evidence.
2. **Evidence Management:** Records evidence metadata, cryptographic hashes and custody events.
3. **Forensic Examiner:** Conducts examinations and documents findings.
4. **Report Generation:** Creates and submits forensic reports.
5. **Prosecutor:** Reviews reports, approves them or requests revisions.
6. **Court Documentation:** Generates relevant evidence reports and certificate templates.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and backend logic |
| Streamlit | Web-based user interface |
| SQLite | Relational database |
| hashlib | Cryptographic hashing |
| SQL | Database queries and management |
| Git and GitHub | Version control and collaboration |

## System Architecture

DEMS uses a modular application structure that separates the user interface, backend operations, database management and evidence storage.

```text
DEMS
│
├── app.py
│
├── backend/
│   ├── Database operations
│   ├── Evidence management
│   ├── Chain of custody
│   ├── Forensic examinations
│   ├── Forensic reports
│   └── Section 106B documentation
│
├── database/
│   ├── evidence.db
│   ├── schema.sql
│   └── migrations/
│
├── storage/
│   └── Evidence files
```

*The directory structure above describes the project's main organizational areas; individual files and modules may evolve during development.*

## Security Considerations

Security and accountability are central to the design of DEMS.

The system incorporates:

- **SHA-256 hashing:** Used to identify changes in digital evidence.
- **Chain-of-custody records:** Maintain a history of evidence handling.
- **Hash-linked custody events:** Help identify alterations to recorded custody history.
- **Role-based access:** Distinguishes administrators, investigators, forensic examiners and reviewers.
- **Audit logging:** Supports accountability by recording relevant system activities.
- **Report versioning:** Maintains a history of forensic report revisions and reviews.

Cryptographic hashes and hash-linked records provide integrity checks, but do not by themselves guarantee authenticity, prevent privileged database manipulation or replace secure access controls and independent verification.

## Installation and Setup

### Prerequisites

- Python 3
- Git
- pip
- A Linux, Windows or macOS environment

### 1. Clone the repository

```bash
git clone https://github.com/OUTKASTS-BLOCK-EVIDENCE/DIGITAL-EVIDENCE-MANAGEMENT-SYSTEM.git
```

### 2. Enter the project directory

```bash
cd DIGITAL-EVIDENCE-MANAGEMENT-SYSTEM
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Linux:

```bash
source venv/bin/activate
```

On Windows:

```powershell
venv\Scripts\activate
```

### 4. Install dependencies

If a `requirements.txt` file is available:

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
streamlit run app.py
```

The application should open in your browser.

*Note: Database initialization and migration requirements may depend on the current project version.*

## Legal and Evidential Context

The project considers the Kenyan legal framework governing electronic evidence, particularly:

- Evidence Act (Cap. 80), Section 78A.
- Evidence Act (Cap. 80), Sections 106A and 106B.
- Computer Misuse and Cybercrimes Act, 2018.

The system is intended to support evidence management and documentation. It does not guarantee that evidence or generated documentation will be admitted by a court.

## Project Status

**Status: Under active development**

The project has implemented major parts of the evidence management and forensic reporting workflow, including:

- Case and evidence management.
- SHA-256 evidence integrity checks.
- Chain-of-custody recording and verification.
- Forensic examination management.
- Forensic findings and report generation.
- Report revision and prosecutor review.
- Case evidence report generation.
- Section 106B certificate documentation.

Further development focuses on interface refinement, workflow testing, security improvements and overall system validation.

## Future Improvements

Potential areas for further development include:

- Stronger authentication and session management.
- More comprehensive access-control testing.
- Secure evidence storage and backup mechanisms.
- Expanded audit-log verification.
- Automated testing and security testing.
- Improved evidence search and filtering.
- Additional forensic analysis integrations.
- Further development of tamper-evident record storage.

## Contributors

Developed by the **OUTKASTS-BLOCK-EVIDENCE** project team as part of an undergraduate Computer Security and Forensics project.

## Disclaimer

This project is an academic prototype developed for educational and research purposes. It is not currently presented as a certified forensic platform or a production-ready law-enforcement system.

Any real-world deployment would require additional security controls, operational validation, legal review and independent testing.
