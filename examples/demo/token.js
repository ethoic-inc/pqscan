const jwt = require("jsonwebtoken");
const alice = crypto.createECDH("prime256v1");
module.exports = (payload, key) => jwt.sign(payload, key, { algorithm: "RS256" });
