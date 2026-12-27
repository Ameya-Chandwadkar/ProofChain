-- Lets the application user create and rebuild the proofchain_test database
-- used by the automated test suite. Runs only when the data volume is first created.
GRANT ALL PRIVILEGES ON `proofchain%`.* TO 'proofchain'@'%';
FLUSH PRIVILEGES;
