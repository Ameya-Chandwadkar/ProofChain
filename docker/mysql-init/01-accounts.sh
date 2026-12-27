#!/bin/bash
# Creates the least-privilege runtime account and lets the owner account manage the
# working and test databases. MySQL runs this when the data volume is first created;
# it is also safe to re-run by hand on an existing volume.
set -euo pipefail

export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"
mysql --protocol=socket -uroot <<SQL
CREATE USER IF NOT EXISTS 'proofchain_app'@'%' IDENTIFIED BY '${PROOFCHAIN_APP_PASSWORD}';
ALTER USER 'proofchain_app'@'%' IDENTIFIED BY '${PROOFCHAIN_APP_PASSWORD}';
GRANT ALL PRIVILEGES ON \`proofchain\`.* TO 'proofchain'@'%' WITH GRANT OPTION;
GRANT ALL PRIVILEGES ON \`proofchain\_test%\`.* TO 'proofchain'@'%' WITH GRANT OPTION;
SQL
