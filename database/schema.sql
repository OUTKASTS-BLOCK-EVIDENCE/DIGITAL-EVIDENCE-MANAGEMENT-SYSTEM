CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL, 

    role TEXT NOT NULL
         CHECK(role IN(
            'ADMIN',
            'FORENSIC EXAMINER',
            'INVESTIGATOR',
            'PROSECUTOR',
            'AUDITOR'

         )),

    is_active INTEGER NOT NULL DEFAULT 1
         CHECK(is_active IN(0, 1)),

    created_at TEXT NOT NULL
    

);

CREATE TABLE IF NOT EXISTS cases(
    id INTEGER PRIMARY KEY,
    case_number TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL, 
    details TEXT,
    status TEXT NOT NULL DEFAULT 'OPEN'
           CHECK(status IN (
            'OPEN',
            'UNDER INVESTIGATION',
            'PENDING REVIEW',
            'CLOSED',
            'ARCHIVED'
           )),

    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,

    FOREIGN KEY (created_by)
        References users(id)
        ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS evidence(
    id INTEGER PRIMARY KEY,
    evidence_number TEXT NOT NULL UNIQUE,
    case_id INTEGER NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    filepath TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    file_type TEXT NOT NULL,
    SHA_256 TEXT NOT NULL,
    details TEXT,
    collected_by INTEGER NOT NULL,
    collected_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'REGISTERED'
          CHECK(status IN(
            'REGISTERED',
            'UNDER INVESTIGATION',
            'IN REVIEW',
            'ARCHIVED'
          )),
    blockchain_status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK(blockchain_status IN ('PENDING', 'CONFIRMED', 'FAILED')),

    blockchain_tx_hash TEXT,

    blockchain_block_number INTEGER,
    
    FOREIGN KEY (case_id)
        References cases(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (collected_by)
        References users(id)
        ON DELETE RESTRICT

);

CREATE TABLE IF NOT EXISTS custody_events(
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    event_time TEXT NOT NULL,
    details TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    blockchain_status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK(blockchain_status IN ('PENDING', 'CONFIRMED', 'FAILED')),

    blockchain_tx_hash TEXT,
    blockchain_block_number INTEGER,

    FOREIGN KEY (evidence_id)
        References evidence(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (user_id)
        References users(id)
        ON DELETE RESTRICT
        
);

CREATE TABLE IF NOT EXISTS audit_logs(
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    action TEXT NOT NULL, 
    resource_type TEXT,
    reource_id INTEGER,
    details TEXT,
    timestamp TEXT,
    
    outcome TEXT NOT NULL 
       CHECK(outcome IN ('SUCCESS', 'FAILURE'))


);

--indexes to make queries easier
CREATE INDEX IF NOT EXISTS idx_evidence_case_id
    ON evidence(case_id);

CREATE INDEX IF NOT EXISTS idx_evidence_sha256
    ON evidence(SHA_256);


