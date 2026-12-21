package sip

import "strings"

// Canonical header names. Message methods compare names with ==, so callers
// must use these constants (or CanonicalName for user supplied names).
const (
	HdrAccept                     = "Accept"
	HdrAcceptContact              = "Accept-Contact"
	HdrAlertInfo                  = "Alert-Info"
	HdrAllow                      = "Allow"
	HdrAllowEvents                = "Allow-Events"
	HdrAuthenticationInfo         = "Authentication-Info"
	HdrAuthorization              = "Authorization"
	HdrCallID                     = "Call-ID"
	HdrCallInfo                   = "Call-Info"
	HdrContact                    = "Contact"
	HdrContentDisposition         = "Content-Disposition"
	HdrContentEncoding            = "Content-Encoding"
	HdrContentLength              = "Content-Length"
	HdrContentType                = "Content-Type"
	HdrCSeq                       = "CSeq"
	HdrDate                       = "Date"
	HdrDiversion                  = "Diversion"
	HdrEvent                      = "Event"
	HdrExpires                    = "Expires"
	HdrFeatureCaps                = "Feature-Caps"
	HdrFrom                       = "From"
	HdrHistoryInfo                = "History-Info"
	HdrIdentity                   = "Identity"
	HdrInfoPackage                = "Info-Package"
	HdrMaxBreadth                 = "Max-Breadth"
	HdrMaxForwards                = "Max-Forwards"
	HdrMinExpires                 = "Min-Expires"
	HdrMinSE                      = "Min-SE"
	HdrPAccessNetworkInfo         = "P-Access-Network-Info"
	HdrPAssertedIdentity          = "P-Asserted-Identity"
	HdrPAssociatedURI             = "P-Associated-URI"
	HdrPCalledPartyID             = "P-Called-Party-ID"
	HdrPChargingFunctionAddresses = "P-Charging-Function-Addresses"
	HdrPChargingVector            = "P-Charging-Vector"
	HdrPEarlyMedia                = "P-Early-Media"
	HdrPPreferredIdentity         = "P-Preferred-Identity"
	HdrPPreferredService          = "P-Preferred-Service"
	HdrPAssertedService           = "P-Asserted-Service"
	HdrPServedUser                = "P-Served-User"
	HdrPVisitedNetworkID          = "P-Visited-Network-ID"
	HdrPath                       = "Path"
	HdrPriority                   = "Priority"
	HdrPrivacy                    = "Privacy"
	HdrProxyAuthenticate          = "Proxy-Authenticate"
	HdrProxyAuthorization         = "Proxy-Authorization"
	HdrProxyRequire               = "Proxy-Require"
	HdrRAck                       = "RAck"
	HdrRecvInfo                   = "Recv-Info"
	HdrReason                     = "Reason"
	HdrRecordRoute                = "Record-Route"
	HdrReferTo                    = "Refer-To"
	HdrReferredBy                 = "Referred-By"
	HdrRejectContact              = "Reject-Contact"
	HdrReplaces                   = "Replaces"
	HdrRequestDisposition         = "Request-Disposition"
	HdrRequire                    = "Require"
	HdrRetryAfter                 = "Retry-After"
	HdrRoute                      = "Route"
	HdrRSeq                       = "RSeq"
	HdrSecurityClient             = "Security-Client"
	HdrSecurityServer             = "Security-Server"
	HdrSecurityVerify             = "Security-Verify"
	HdrServer                     = "Server"
	HdrServiceRoute               = "Service-Route"
	HdrSessionExpires             = "Session-Expires"
	HdrSIPIfMatch                 = "SIP-If-Match"
	HdrSIPETag                    = "SIP-ETag"
	HdrSubject                    = "Subject"
	HdrSubscriptionState          = "Subscription-State"
	HdrSupported                  = "Supported"
	HdrTimestamp                  = "Timestamp"
	HdrTo                         = "To"
	HdrUnsupported                = "Unsupported"
	HdrUserAgent                  = "User-Agent"
	HdrVia                        = "Via"
	HdrWarning                    = "Warning"
	HdrWWWAuthenticate            = "WWW-Authenticate"
	HdrXHyperionTrace             = "X-Hyperion-Trace"
)

// byLen indexes the canonical names by length for case-insensitive lookup
// without allocating.
var byLen [40][]string

func init() {
	for _, n := range []string{HdrAccept, HdrAcceptContact, HdrAlertInfo, HdrAllow, HdrAllowEvents, HdrAuthenticationInfo,
		HdrAuthorization, HdrCallID, HdrCallInfo, HdrContact, HdrContentDisposition, HdrContentEncoding, HdrContentLength,
		HdrContentType, HdrCSeq, HdrDate, HdrDiversion, HdrEvent, HdrExpires, HdrFeatureCaps, HdrFrom, HdrHistoryInfo,
		HdrIdentity, HdrInfoPackage, HdrMaxBreadth, HdrMaxForwards, HdrMinExpires, HdrMinSE, HdrPAccessNetworkInfo, HdrPAssertedIdentity, HdrPAssociatedURI,
		HdrPCalledPartyID, HdrPChargingFunctionAddresses, HdrPChargingVector, HdrPEarlyMedia, HdrPPreferredIdentity,
		HdrPPreferredService, HdrPAssertedService, HdrPServedUser, HdrPVisitedNetworkID, HdrPath, HdrPriority, HdrPrivacy,
		HdrProxyAuthenticate, HdrProxyAuthorization, HdrProxyRequire, HdrRAck, HdrRecvInfo, HdrReason, HdrRecordRoute, HdrReferTo,
		HdrReferredBy, HdrRejectContact, HdrReplaces, HdrRequestDisposition, HdrRequire, HdrRetryAfter, HdrRoute, HdrRSeq,
		HdrSecurityClient, HdrSecurityServer, HdrSecurityVerify, HdrServer, HdrServiceRoute, HdrSessionExpires, HdrSIPIfMatch,
		HdrSIPETag, HdrSubject, HdrSubscriptionState, HdrSupported, HdrTimestamp, HdrTo, HdrUnsupported, HdrUserAgent, HdrVia,
		HdrWarning, HdrWWWAuthenticate, HdrXHyperionTrace} {
		byLen[len(n)] = append(byLen[len(n)], n)
	}
}

// compact maps RFC 3261 §7.3.3 (and extension) compact forms.
func compact(c byte) string {
	switch c | 0x20 {
	case 'i':
		return HdrCallID
	case 'm':
		return HdrContact
	case 'e':
		return HdrContentEncoding
	case 'l':
		return HdrContentLength
	case 'c':
		return HdrContentType
	case 'f':
		return HdrFrom
	case 's':
		return HdrSubject
	case 'k':
		return HdrSupported
	case 't':
		return HdrTo
	case 'v':
		return HdrVia
	case 'r':
		return HdrReferTo
	case 'b':
		return HdrReferredBy
	case 'o':
		return HdrEvent
	case 'u':
		return HdrAllowEvents
	case 'x':
		return HdrSessionExpires
	case 'a':
		return HdrAcceptContact
	case 'j':
		return HdrRejectContact
	case 'd':
		return HdrRequestDisposition
	case 'y':
		return HdrIdentity
	}
	return ""
}

// CanonicalName maps a header name (any case, compact or full) to its
// canonical spelling. Unknown names are returned unchanged.
func CanonicalName(n string) string {
	if len(n) == 1 {
		if c := compact(n[0]); c != "" {
			return c
		}
		return n
	}
	if len(n) < len(byLen) {
		cands := byLen[len(n)]
		// Most stacks send canonical spelling: try exact matches first.
		for _, c := range cands {
			if c == n {
				return c
			}
		}
		for _, c := range cands {
			if c[0]|0x20 == n[0]|0x20 && strings.EqualFold(c, n) {
				return c
			}
		}
	}
	return n
}

// Methods.
const (
	MethodInvite    = "INVITE"
	MethodAck       = "ACK"
	MethodBye       = "BYE"
	MethodCancel    = "CANCEL"
	MethodRegister  = "REGISTER"
	MethodOptions   = "OPTIONS"
	MethodSubscribe = "SUBSCRIBE"
	MethodNotify    = "NOTIFY"
	MethodPublish   = "PUBLISH"
	MethodMessage   = "MESSAGE"
	MethodInfo      = "INFO"
	MethodPrack     = "PRACK"
	MethodUpdate    = "UPDATE"
	MethodRefer     = "REFER"
)

// ReasonPhrase returns the default reason phrase for a status code.
func ReasonPhrase(code int) string {
	switch code {
	case 100:
		return "Trying"
	case 180:
		return "Ringing"
	case 181:
		return "Call Is Being Forwarded"
	case 182:
		return "Queued"
	case 183:
		return "Session Progress"
	case 200:
		return "OK"
	case 202:
		return "Accepted"
	case 204:
		return "No Notification"
	case 300:
		return "Multiple Choices"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Moved Temporarily"
	case 305:
		return "Use Proxy"
	case 380:
		return "Alternative Service"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 402:
		return "Payment Required"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 406:
		return "Not Acceptable"
	case 407:
		return "Proxy Authentication Required"
	case 408:
		return "Request Timeout"
	case 410:
		return "Gone"
	case 413:
		return "Request Entity Too Large"
	case 414:
		return "Request-URI Too Long"
	case 415:
		return "Unsupported Media Type"
	case 416:
		return "Unsupported URI Scheme"
	case 420:
		return "Bad Extension"
	case 421:
		return "Extension Required"
	case 423:
		return "Interval Too Brief"
	case 440:
		return "Max-Breadth Exceeded"
	case 480:
		return "Temporarily Unavailable"
	case 481:
		return "Call/Transaction Does Not Exist"
	case 482:
		return "Loop Detected"
	case 483:
		return "Too Many Hops"
	case 484:
		return "Address Incomplete"
	case 485:
		return "Ambiguous"
	case 486:
		return "Busy Here"
	case 487:
		return "Request Terminated"
	case 488:
		return "Not Acceptable Here"
	case 489:
		return "Bad Event"
	case 491:
		return "Request Pending"
	case 493:
		return "Undecipherable"
	case 494:
		return "Security Agreement Required"
	case 500:
		return "Server Internal Error"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Server Time-out"
	case 505:
		return "Version Not Supported"
	case 513:
		return "Message Too Large"
	case 580:
		return "Precondition Failure"
	case 600:
		return "Busy Everywhere"
	case 603:
		return "Decline"
	case 604:
		return "Does Not Exist Anywhere"
	case 606:
		return "Not Acceptable"
	}
	switch code / 100 {
	case 1:
		return "Trying"
	case 2:
		return "OK"
	case 3:
		return "Redirect"
	case 4:
		return "Client Error"
	case 5:
		return "Server Error"
	}
	return "Global Failure"
}
