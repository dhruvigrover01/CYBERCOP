# URL Security Scanner API

A comprehensive FastAPI-based URL security scanner that analyzes websites for potential security risks using multiple detection methods.

## Features

- **Domain Age Analysis**: Uses WHOIS data to determine domain creation date and assess risk based on age
- **SSL Certificate Validation**: Checks SSL certificate validity, expiration, and issuer information
- **Google Safe Browsing Integration**: Checks URLs against Google's Safe Browsing database (requires API key)
- **Suspicious Keyword Detection**: Scans webpage content for common phishing/scam keywords
- **Risk Scoring**: Provides an overall risk assessment (Safe, Suspicious, Dangerous)

## Installation

1. **Clone or download the project files**

2. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Optional: Get Google Safe Browsing API Key**
   - Visit [Google Cloud Console](https://console.cloud.google.com/)
   - Enable the Safe Browsing API
   - Create credentials and get your API key

## Usage

### Starting the Server

```bash
python main.py
```

The server will start on `http://localhost:8000`

### API Endpoints

#### Scan URL
```
GET /scan?url=<target_url>&google_api_key=<optional_api_key>
```

**Parameters:**
- `url` (required): The URL to scan (must include protocol, e.g., `https://example.com`)
- `google_api_key` (optional): Your Google Safe Browsing API key

**Example Request:**
```bash
curl "http://localhost:8000/scan?url=https://example.com"
```

**Example Response:**
```json
{
  "url": "https://example.com",
  "domain_age_days": 12045,
  "domain_age_status": "Well Established (Very Low Risk)",
  "ssl_valid": true,
  "ssl_details": {
    "valid": true,
    "issuer": {
      "countryName": "US",
      "organizationName": "DigiCert Inc",
      "commonName": "DigiCert TLS RSA SHA256 2020 CA1"
    },
    "subject": {
      "countryName": "US",
      "stateOrProvinceName": "California",
      "localityName": "Los Angeles",
      "organizationName": "Internet Corporation for Assigned Names and Numbers",
      "commonName": "www.example.org"
    },
    "not_after": "2024-03-30T23:59:59",
    "not_before": "2023-02-28T00:00:00",
    "days_until_expiry": 180,
    "serial_number": "0A:1B:2C:3D:4E:5F"
  },
  "blacklist_status": "API key not configured",
  "suspicious_keywords": [],
  "risk_score": "Safe",
  "details": {
    "domain_info": {
      "age_days": 12045,
      "status": "Well Established (Very Low Risk)",
      "creation_date": "1992-01-01T00:00:00",
      "registrar": "VeriSign Global Registry Services"
    },
    "ssl_info": { ... },
    "content_info": {
      "status": "Scanned",
      "suspicious_keywords": [],
      "keyword_count": 0,
      "content_length": 15234
    },
    "blacklist_info": {
      "status": "API key not configured",
      "threats": [],
      "safe": true,
      "note": "Google Safe Browsing check requires API key configuration"
    },
    "scan_timestamp": "2024-01-15T10:30:45.123456+00:00"
  }
}
```

#### Health Check
```
GET /health
```

#### API Documentation
```
GET /docs
```
Interactive API documentation powered by Swagger UI.

## Risk Scoring Algorithm

The risk score is calculated based on multiple factors:

### Domain Age
- **Very New** (< 30 days): +4 risk points
- **New** (30 days - 1 year): +2 risk points  
- **Established** (1-3 years): +1 risk point
- **Well Established** (3+ years): +0 risk points
- **Unknown**: +2 risk points

### SSL Certificate
- **Invalid/Missing**: +3 risk points
- **Valid**: +0 risk points

### Blacklist Status
- **Blacklisted**: +5 risk points
- **Safe**: +0 risk points

### Suspicious Keywords
- **5+ keywords**: +4 risk points
- **3-5 keywords**: +2 risk points
- **1-2 keywords**: +1 risk point
- **0 keywords**: +0 risk points

### Final Score
- **0-2 points**: Safe
- **3-6 points**: Suspicious  
- **7+ points**: Dangerous

## Suspicious Keywords Detected

The scanner looks for common phishing and scam indicators including:

- Discount/offer keywords: "90% off", "95% off", "99% off", "free gift", "limited time"
- Urgency keywords: "act now", "urgent", "hurry up", "last chance"
- Scam keywords: "you have won", "congratulations", "instant winner"
- Financial scam keywords: "get rich quick", "guaranteed income", "double your money"
- Phishing keywords: "account suspended", "verify account", "tax refund"

## Error Handling

The API includes comprehensive error handling:

- **400 Bad Request**: Invalid URL format
- **500 Internal Server Error**: Scan failure with detailed error message
- Individual check failures are logged but don't stop the overall scan

## Limitations

1. **Google Safe Browsing**: Requires API key for full functionality
2. **WHOIS Data**: Some domains may not return creation dates
3. **SSL Checks**: Only validates certificate validity, not security strength
4. **Content Analysis**: Only checks for predefined suspicious keywords
5. **Rate Limiting**: No rate limiting implemented (consider adding for production)

## Security Considerations

- The scanner makes HTTP requests to target URLs - ensure proper network security
- WHOIS queries may be rate-limited by providers
- Consider implementing request validation and rate limiting for production use
- API keys should be kept secure and not logged

## Development

### Adding New Keyword Categories
Edit the `SUSPICIOUS_KEYWORDS` list in `main.py` to add new detection patterns.

### Customizing Risk Scoring
Modify the `calculate_risk_score` method in the `URLScanner` class to adjust scoring weights.

### Adding New Checks
Implement additional security checks by adding new methods to the `URLScanner` class and updating the main scan endpoint.

## License

This project is provided as-is for educational and security research purposes.
