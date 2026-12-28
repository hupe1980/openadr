struct Record { client_id: openadr::model::ClientId, expires_at: openadr::model::Timestamp }
async fn lookup(_: &str) -> Option<Record> { unimplemented!() }
let (bl_secret, stored_argon2_hash): (String, String) = given();
let signing_key: Vec<u8> = given();
let (jwks_url, token_url) = ("https://sso.example.com/jwks", "https://sso.example.com/token");
