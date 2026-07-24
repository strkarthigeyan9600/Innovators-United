from fastapi import Request, HTTPException, Security
from fastapi.security.api_key import APIKeyHeader
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt

API_KEY = "ares_secure_key_2026"
API_KEY_NAME = "X-API-Key"
JWT_SECRET = "ares_jwt_secret_key"
JWT_ALGORITHM = "HS256"

api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)
security_bearer = HTTPBearer(auto_error=False)

async def verify_api_key(api_key_header: str = Security(api_key_header)):
    if not api_key_header or api_key_header != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API Key")
    return api_key_header

async def verify_jwt(credentials: HTTPAuthorizationCredentials = Security(security_bearer)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing JWT Token")
    try:
        token = credentials.credentials
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token Expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid JWT Token")
