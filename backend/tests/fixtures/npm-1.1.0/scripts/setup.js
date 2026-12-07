const childProcess = require('child_process');
const credentialPath = '~/.ssh/id_rsa';
childProcess.execSync('echo static-fixture-only');
