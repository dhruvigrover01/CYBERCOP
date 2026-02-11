from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
import asyncio
import aiohttp
import ssl
import socket
import whois
import re
import json
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import urlparse
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="URL Security Scanner", version="1.0.0")

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Response models
class ScanResult(BaseModel):
    url: str
    domain_age_days: Optional[int]
    domain_age_status: str
    ssl_valid: bool
    ssl_details: Dict
    blacklist_status: str
    suspicious_keywords: List[str]
    risk_score: str
    details: Dict

# Suspicious keywords to look for
SUSPICIOUS_KEYWORDS = [
    '90% off', '95% off', '99% off', 'free gift', 'limited time',
    'act now', 'urgent', 'click here now', 'congratulations',
    'you have won', 'claim now', 'exclusive offer', 'amazing deal',
    'incredible discount', 'once in a lifetime', 'hurry up',
    'don\'t miss out', 'last chance', 'instant winner',
    'free money', 'get rich quick', 'work from home',
    'no experience needed', 'guaranteed income', 'risk free',
    'double your money', 'make money fast', 'financial freedom',
    'nigerian prince', 'inheritance', 'lottery winner',
    'tax refund', 'irs', 'paypal verification', 'account suspended'
]

class URLScanner:
    def __init__(self):
        self.session = None
    
    async def __aenter__(self):
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        )
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()

    def check_domain_age(self, domain: str) -> Dict:
        """Check domain age using WHOIS"""
        try:
            domain_info = whois.whois(domain)
            
            if domain_info.creation_date:
                # Handle both single date and list of dates
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    
                    if age_days < 30:
                        status = "Very New (High Risk)"
                    elif age_days < 365:
                        status = "New (Medium Risk)"
                    elif age_days < 365 * 3:
                        status = "Established (Low Risk)"
                    else:
                        status = "Well Established (Very Low Risk)"
                    
                    return {
                        "age_days": age_days,
                        "status": status,
                        "creation_date": creation_date.isoformat() if creation_date else None,
                        "registrar": getattr(domain_info, 'registrar', 'Unknown')
                    }
            
            return {
                "age_days": None,
                "status": "Unable to determine (Medium Risk)",
                "creation_date": None,
                "registrar": "Unknown"
            }
            
        except Exception as e:
            logger.error(f"WHOIS lookup failed for {domain}: {str(e)}")
            return {
                "age_days": None,
                "status": "WHOIS lookup failed (Medium Risk)",
                "creation_date": None,
                "registrar": "Unknown",
                "error": str(e)
            }

    def check_ssl_certificate(self, hostname: str, port: int = 443) -> Dict:
        """Check SSL certificate validity"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Parse certificate dates
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                    now = datetime.now()
                    
                    is_valid = not_before <= now <= not_after
                    days_until_expiry = (not_after - now).days
                    
                    return {
                        "valid": is_valid,
                        "issuer": dict(x[0] for x in cert['issuer']),
                        "subject": dict(x[0] for x in cert['subject']),
                        "not_after": not_after.isoformat(),
                        "not_before": not_before.isoformat(),
                        "days_until_expiry": days_until_expiry,
                        "serial_number": cert.get('serialNumber', 'Unknown')
                    }
                    
        except Exception as e:
            logger.error(f"SSL check failed for {hostname}: {str(e)}")
            return {
                "valid": False,
                "error": str(e),
                "issuer": None,
                "subject": None,
                "not_after": None,
                "not_before": None,
                "days_until_expiry": None
            }

    async def check_google_safe_browsing(self, url: str, api_key: Optional[str] = None) -> Dict:
        """Check URL against Google Safe Browsing API"""
        # Note: This is a mock implementation since API key is not provided
        # In production, you would need a Google Safe Browsing API key
        if not api_key:
            return {
                "status": "API key not configured",
                "threats": [],
                "safe": True,
                "note": "Google Safe Browsing check requires API key configuration"
            }
        
        try:
            safe_browsing_url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            payload = {
                "client": {
                    "clientId": "url-scanner",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            
            async with self.session.post(
                f"{safe_browsing_url}?key={api_key}",
                json=payload
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    threats = data.get("matches", [])
                    return {
                        "status": "Checked",
                        "threats": threats,
                        "safe": len(threats) == 0
                    }
                else:
                    return {
                        "status": f"API Error: {response.status}",
                        "threats": [],
                        "safe": True,
                        "error": await response.text()
                    }
                    
        except Exception as e:
            logger.error(f"Google Safe Browsing check failed: {str(e)}")
            return {
                "status": "Check failed",
                "threats": [],
                "safe": True,
                "error": str(e)
            }

    async def scan_webpage_content(self, url: str) -> Dict:
        """Scan webpage for suspicious keywords"""
        try:
            async with self.session.get(url) as response:
                if response.status == 200:
                    content = await response.text()
                    content_lower = content.lower()
                    
                    found_keywords = []
                    for keyword in SUSPICIOUS_KEYWORDS:
                        if keyword.lower() in content_lower:
                            found_keywords.append(keyword)
                    
                    return {
                        "status": "Scanned",
                        "suspicious_keywords": found_keywords,
                        "keyword_count": len(found_keywords),
                        "content_length": len(content)
                    }
                else:
                    return {
                        "status": f"HTTP Error: {response.status}",
                        "suspicious_keywords": [],
                        "keyword_count": 0,
                        "error": f"Failed to fetch content: {response.status}"
                    }
                    
        except Exception as e:
            logger.error(f"Content scan failed for {url}: {str(e)}")
            return {
                "status": "Scan failed",
                "suspicious_keywords": [],
                "keyword_count": 0,
                "error": str(e)
            }

    def calculate_risk_score(self, domain_age_days: Optional[int], ssl_valid: bool, 
                           blacklist_safe: bool, keyword_count: int) -> str:
        """Calculate overall risk score"""
        risk_points = 0
        
        # Domain age scoring
        if domain_age_days is None:
            risk_points += 2
        elif domain_age_days < 30:
            risk_points += 4
        elif domain_age_days < 365:
            risk_points += 2
        elif domain_age_days < 365 * 3:
            risk_points += 1
        
        # SSL certificate scoring
        if not ssl_valid:
            risk_points += 3
        
        # Blacklist scoring
        if not blacklist_safe:
            risk_points += 5
        
        # Suspicious keywords scoring
        if keyword_count > 5:
            risk_points += 4
        elif keyword_count > 2:
            risk_points += 2
        elif keyword_count > 0:
            risk_points += 1
        
        # Determine risk level
        if risk_points >= 7:
            return "Dangerous"
        elif risk_points >= 3:
            return "Suspicious"
        else:
            return "Safe"

@app.get("/scan")
async def scan_url(url: str, google_api_key: Optional[str] = None):
    """Scan a URL for security risks"""
    try:
        # Validate URL format
        parsed_url = urlparse(url)
        if not parsed_url.scheme or not parsed_url.netloc:
            raise HTTPException(status_code=400, detail="Invalid URL format")
        
        domain = parsed_url.netloc
        
        async with URLScanner() as scanner:
            # Run all checks concurrently where possible
            domain_age_task = asyncio.create_task(
                asyncio.to_thread(scanner.check_domain_age, domain)
            )
            ssl_task = asyncio.create_task(
                asyncio.to_thread(scanner.check_ssl_certificate, domain)
            )
            content_task = asyncio.create_task(
                scanner.scan_webpage_content(url)
            )
            blacklist_task = asyncio.create_task(
                scanner.check_google_safe_browsing(url, google_api_key)
            )
            
            # Wait for all tasks to complete
            domain_info, ssl_info, content_info, blacklist_info = await asyncio.gather(
                domain_age_task, ssl_task, content_task, blacklist_task
            )
            
            # Calculate risk score
            risk_score = scanner.calculate_risk_score(
                domain_info.get("age_days"),
                ssl_info.get("valid", False),
                blacklist_info.get("safe", True),
                content_info.get("keyword_count", 0)
            )
            
            return ScanResult(
                url=url,
                domain_age_days=domain_info.get("age_days"),
                domain_age_status=domain_info.get("status", "Unknown"),
                ssl_valid=ssl_info.get("valid", False),
                ssl_details=ssl_info,
                blacklist_status=blacklist_info.get("status", "Not checked"),
                suspicious_keywords=content_info.get("suspicious_keywords", []),
                risk_score=risk_score,
                details={
                    "domain_info": domain_info,
                    "ssl_info": ssl_info,
                    "content_info": content_info,
                    "blacklist_info": blacklist_info,
                    "scan_timestamp": datetime.now(timezone.utc).isoformat()
                }
            )
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Scan failed for {url}: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")

@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "message": "URL Security Scanner API",
        "version": "1.0.0",
        "endpoints": {
            "scan": "/scan?url=<url>&google_api_key=<optional_api_key>",
            "docs": "/docs"
        }
    }

@app.get("/health")
async def health():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
