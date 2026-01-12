// antibot.js - Client-Side Reporting Only (Server Does the Blocking)

// ===== ENHANCED BOT DETECTION =====
function detectBot() {
    const botPatterns = [
        /bot/i, /crawl/i, /spider/i, /slurp/i, /mediapartners/i,
        /headless/i, /phantom/i, /selenium/i, /webdriver/i, /scraper/i,
        /curl\/[\d.]+$/i, /wget\/[\d.]+$/i,
        /python-requests/i, /python-urllib/i,
        /java\/[\d.]+$/i,
        /go-http-client/i, /ruby\/[\d.]+$/i,
        /axios\/[\d.]+$/i, /okhttp/i, /httpclient/i, /node-fetch/i
    ];
    
    const userAgent = navigator.userAgent;
    const platform = navigator.platform;
    
    const isDirectBot = botPatterns.some(pattern => pattern.test(userAgent));
    
    const isHeadless = (
        navigator.webdriver === true ||
        navigator.plugins.length === 0 ||
        !navigator.languages ||
        navigator.languages.length === 0
    );
    
    const hasAutomationTools = !!(
        window.document.documentElement.getAttribute('webdriver') ||
        window.callPhantom ||
        window._phantom ||
        window.phantom
    );
    
    let suspicionScore = 0;
    let reasons = [];
    
    if (isDirectBot) {
        suspicionScore += 100;
        reasons.push('Bot user-agent');
    }
    if (isHeadless) {
        suspicionScore += 80;
        reasons.push('Headless browser');
    }
    if (hasAutomationTools) {
        suspicionScore += 100;
        reasons.push('Automation tools');
    }
    
    const isSuspicious = suspicionScore >= 80;
    
    return {
        isBot: isSuspicious,
        userAgent: userAgent,
        platform: platform,
        suspicionScore: suspicionScore,
        reason: reasons.length > 0 ? reasons.join(', ') : null
    };
}

// ===== BROWSER FINGERPRINTING =====
function getBrowserFingerprint() {
    try {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        ctx.textBaseline = 'top';
        ctx.font = '14px Arial';
        ctx.fillText('fingerprint', 2, 2);
        
        return {
            canvasHash: canvas.toDataURL().slice(-50),
            screen: `${screen.width}x${screen.height}x${screen.colorDepth}`,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            language: navigator.language,
            platform: navigator.platform,
            hardwareConcurrency: navigator.hardwareConcurrency || 'unknown',
            deviceMemory: navigator.deviceMemory || 'unknown',
            pluginsCount: navigator.plugins.length
        };
    } catch (error) {
        return { error: 'Fingerprint failed' };
    }
}

// ===== GEO & IP DATA =====
async function getLocationData() {
    try {
        const response = await fetch("https://ipinfo.io/json?token=6646828ead20c6");
        const data = await response.json();
        
        return {
            ip: data.ip,
            hostname: data.hostname,
            city: data.city,
            region: data.region,
            country: data.country,
            countryName: getCountryName(data.country),
            loc: data.loc,
            org: data.org,
            postal: data.postal,
            timezone: data.timezone,
            asn: extractASN(data.org),
            isp: data.org ? data.org.split(' ').slice(1).join(' ') : 'Unknown'
        };
    } catch (error) {
        console.error("Location fetch error:", error);
        return { 
            ip: "Unknown", 
            country: "Unknown", 
            countryName: "Unknown",
            org: "Unknown" 
        };
    }
}

function extractASN(org) {
    if (!org) return null;
    const match = org.match(/AS(\d+)/);
    return match ? match[1] : null;
}

function getCountryName(code) {
    const countries = {
        'US': 'United States', 'GB': 'United Kingdom', 'CA': 'Canada',
        'AU': 'Australia', 'DE': 'Germany', 'FR': 'France', 'IT': 'Italy',
        'ES': 'Spain', 'NL': 'Netherlands', 'SE': 'Sweden', 'NO': 'Norway',
        'DK': 'Denmark', 'FI': 'Finland', 'PL': 'Poland', 'RU': 'Russia',
        'CN': 'China', 'JP': 'Japan', 'KR': 'South Korea', 'IN': 'India',
        'BR': 'Brazil', 'MX': 'Mexico', 'AR': 'Argentina', 'NG': 'Nigeria',
        'ZA': 'South Africa', 'EG': 'Egypt', 'SA': 'Saudi Arabia'
    };
    return countries[code] || code;
}

// ===== VPN/PROXY DETECTION (FOR REPORTING ONLY) =====
function checkForNonResidentialIP(locationData) {
    const legitISPKeywords = [
        'telecom', 'telecommunications', 'telephone',
        'mobile', 'cellular', 'wireless',
        'broadband', 'internet service',
        'cable', 'fiber', 'fibre',
        'isp', 'internet provider',
        'communications', 'networks limited', 'networks ltd',
        'airtel', 'mtn', 'glo', '9mobile', 'vodafone', 'orange',
        'telstra', 'verizon', 'att', 'sprint', 't-mobile',
        'comcast', 'spectrum', 'cox', 'centurylink', 'frontier'
    ];

    const cloudProviders = [
        'digitalocean', 'digital ocean',
        'amazon web services', 'aws', 'amazon data services', 'amazon.com',
        'google cloud', 'google llc',
        'microsoft corporation', 'microsoft azure', 'azure',
        'linode', 'akamai technologies',
        'vultr', 'choopa',
        'ovh', 'ovh sas', 'ovh hosting',
        'scaleway',
        'hetzner', 'hetzner online',
        'rackspace',
        'cloudflare', 'cloudflare inc',
        'fastly',
        'contabo',
        'oracle cloud', 'ibm cloud', 'alibaba cloud', 'tencent cloud'
    ];

    const datacenterKeywords = [
        'data center', 'datacenter', 'data centre', 'datacentre',
        'colocation', 'colo facility',
        'server farm',
        'dedicated server hosting',
        'vps hosting', 'virtual private server hosting'
    ];

    const vpnKeywords = [
        'vpn', 'virtual private network',
        'proxy server', 'proxy service',
        'nordvpn', 'expressvpn', 'surfshark', 'protonvpn', 'cyberghost',
        'privatevpn', 'purevpn', 'ipvanish', 'tunnelbear',
        'hide my ass', 'hidemyass', 'hma',
        'private internet access', 'pia-vpn',
        'windscribe', 'hotspot shield',
        'torguard', 'astrill', 'ivacy', 'zenmate', 'mullvad',
        'anonymizer', 'privacy network',
        'smartproxy', 'bright data', 'luminati', 'oxylabs'
    ];

    const org = (locationData.org || '').toLowerCase();
    const hostname = (locationData.hostname || '').toLowerCase();
    
    const isLegitISP = legitISPKeywords.some(k => org.includes(k) || hostname.includes(k));
    
    const isCloudProvider = !isLegitISP && cloudProviders.some(p => 
        org.includes(p) || hostname.includes(p)
    );
    const isDatacenter = !isLegitISP && datacenterKeywords.some(k => 
        org.includes(k) || hostname.includes(k)
    );
    const isVPN = vpnKeywords.some(k => org.includes(k) || hostname.includes(k));

    const suspiciousASNs = [
        '16509', '14618', '15169', '8075', '396982', '13335', '20940',
        '14061', '62567', '63949', '20473', '16276', '35540', '24940',
        '12876', '51167', '31898', '36351', '45102', '132203', '26347',
        '46606', '26496', '27357', '174', '3356', '6939', '36352',
        '46844', '8100', '9009', '60068', '202425'
    ];
    
    const isSuspiciousASN = suspiciousASNs.includes(locationData.asn);
    const isNonResidential = isCloudProvider || isDatacenter || isVPN || isSuspiciousASN;

    return {
        isNonResidential: isNonResidential,
        type: isVPN ? 'VPN/Proxy' : 
              isCloudProvider ? 'Cloud Provider' :
              isDatacenter ? 'Data Center' : 
              isSuspiciousASN ? 'Suspicious Network' : 
              'Residential/ISP',
        isVPN: isVPN,
        isDataCenter: isCloudProvider || isDatacenter
    };
}

// ===== CLICK TRACKING =====
function setupClickTracking() {
    let clickCount = 0;
    let lastClickTime = Date.now();
    
    document.addEventListener('click', async (e) => {
        clickCount++;
        const currentTime = Date.now();
        const timeSinceLastClick = currentTime - lastClickTime;
        lastClickTime = currentTime;
        
        try {
            await fetch('/__track-click', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    clickCount: clickCount,
                    timeSinceLastClick: timeSinceLastClick,
                    element: e.target.tagName,
                    x: e.clientX,
                    y: e.clientY,
                    timestamp: new Date().toISOString()
                })
            });
        } catch (error) {
            console.error('Click tracking error:', error);
        }
    });
}

// ===== REPORT TO SERVER (NO BLOCKING) =====
async function reportToServer(status, reason, locationData, botInfo, fingerprint, ipCheck) {
    try {
        const response = await fetch('/__antibot-report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                status: status,
                reason: reason,
                timestamp: new Date().toISOString(),
                ip: locationData.ip,
                country: locationData.country,
                countryName: locationData.countryName,
                city: locationData.city,
                region: locationData.region,
                coordinates: locationData.loc,
                timezone: locationData.timezone,
                org: locationData.org,
                isp: locationData.isp,
                asn: locationData.asn,
                hostname: locationData.hostname,
                isBot: botInfo.isBot,
                botReason: botInfo.reason,
                userAgent: botInfo.userAgent,
                suspicionScore: botInfo.suspicionScore,
                ipType: ipCheck.type,
                isVPN: ipCheck.isVPN,
                isDataCenter: ipCheck.isDataCenter,
                fingerprint: fingerprint,
                pageUrl: window.location.href,
                referrer: document.referrer || 'Direct'
            })
        });
        
        return await response.json();
    } catch (error) {
        console.error('Report error:', error);
    }
}

// ===== MAIN INITIALIZATION (REPORTING ONLY - NO BLOCKING) =====
window.addEventListener('load', async function() {
    try {
        console.log('📊 Client-side reporting starting...');
        
        // Gather detection data
        const botInfo = detectBot();
        const fingerprint = getBrowserFingerprint();
        const locationData = await getLocationData();
        const ipCheck = checkForNonResidentialIP(locationData);
        
        console.log(`🤖 Bot Score: ${botInfo.suspicionScore}`);
        console.log(`📡 IP Type: ${ipCheck.type}`);
        console.log(`🏢 Org: ${locationData.org}`);
        
        // Determine status for reporting
        let status = "ALLOWED";
        let reason = "Legitimate visitor";
        
        if (botInfo.isBot) {
            status = "CLIENT_DETECTED_BOT";
            reason = `Bot detected: ${botInfo.reason}`;
        } else if (ipCheck.isNonResidential) {
            status = "CLIENT_DETECTED_VPN";
            reason = `Non-residential IP: ${ipCheck.type}`;
        }
        
        // Report to server (but don't block - server already decided)
        await reportToServer(status, reason, locationData, botInfo, fingerprint, ipCheck);
        
        console.log('✅ Client reporting complete - Server controls access');
        
        // Always setup click tracking (server already blocked if needed)
        setupClickTracking();
        
    } catch (error) {
        console.error('Client reporting error:', error);
    }
});