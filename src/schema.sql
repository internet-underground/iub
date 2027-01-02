PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS parameters(uid TEXT REFERENCES users,key TEXT,value TEXT NOT NULL,PRIMARY KEY(uid,key));
CREATE TABLE IF NOT EXISTS certificates(serial TEXT PRIMARY KEY,uid TEXT NOT NULL REFERENCES users,der BLOB NOT NULL,spki BLOB NOT NULL,issued INTEGER DEFAULT(unixepoch()),revoked INTEGER,public INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS by_user ON certificates(uid,issued);
CREATE TABLE IF NOT EXISTS registrations(uid TEXT PRIMARY KEY REFERENCES users,serial TEXT NOT NULL REFERENCES certificates);
CREATE TABLE IF NOT EXISTS membership(uid TEXT PRIMARY KEY REFERENCES users,joined TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS proofs(
 uid TEXT PRIMARY KEY REFERENCES users,
 serial TEXT REFERENCES certificates,
 purpose TEXT NOT NULL CHECK(purpose IN ('issue','renew','reauth')),
 spki BLOB NOT NULL,
 days INTEGER NOT NULL,
 nonce TEXT NOT NULL,
 cn TEXT NOT NULL,
 expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,time INTEGER DEFAULT(unixepoch()),actor TEXT,action TEXT,target TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS roles(uid TEXT PRIMARY KEY,level TEXT);

CREATE TABLE IF NOT EXISTS delegate_proofs(
 uid TEXT PRIMARY KEY REFERENCES users, request BLOB NOT NULL, cn TEXT NOT NULL,
 message TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS delegates(
 id TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES users, cn TEXT NOT NULL,
 request BLOB NOT NULL, message TEXT NOT NULL, signature TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','issued','cancelled','revoke_pending','revoked')),
 serial TEXT UNIQUE, cert BLOB, created INTEGER DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS delegate_owner ON delegates(uid,status);

-- One entry per public key. Only the latest certificate can renew in place.
CREATE TABLE IF NOT EXISTS key_history(
 fingerprint BLOB PRIMARY KEY NOT NULL,
 uid TEXT REFERENCES users(id),
 serial TEXT REFERENCES certificates(serial)
);
