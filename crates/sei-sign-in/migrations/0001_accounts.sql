-- All that is kept about an account.
CREATE TABLE accounts (
  -- Random. It is in the certificates of the Spaces of this account.
  account TEXT PRIMARY KEY CHECK (length(account) = 32 AND account NOT GLOB '*[^0-9a-f]*'),
  -- The number of the key, a colon, and the HMAC of who signed in.
  digest TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  blocked_at INTEGER
) STRICT;

-- What relays read. It only grows, and AUTOINCREMENT never gives a number out twice.
CREATE TABLE blocked (
  number INTEGER PRIMARY KEY AUTOINCREMENT,
  account TEXT NOT NULL UNIQUE
) STRICT;

-- However an account ends, its certificates must end with it.
CREATE TRIGGER block AFTER UPDATE OF blocked_at ON accounts WHEN NEW.blocked_at IS NOT NULL
BEGIN
  INSERT OR IGNORE INTO blocked (account) VALUES (NEW.account);
END;
CREATE TRIGGER close AFTER DELETE ON accounts
BEGIN
  INSERT OR IGNORE INTO blocked (account) VALUES (OLD.account);
END;

-- The rest is gone a few minutes after it expires.

CREATE TABLE logins (
  login TEXT PRIMARY KEY,
  space TEXT NOT NULL,
  -- An HMAC, not the code.
  code TEXT NOT NULL UNIQUE,
  -- Who confirmed it.
  account TEXT,
  expires INTEGER NOT NULL
) STRICT;

CREATE TABLE counters (
  -- An HMAC of what is counted, such as an address.
  name TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
