package diameter

// Ro online charging (RFC 4006 credit control with TS 32.299 IMS
// information) and a few extra Rx AVPs used by the P-CSCF.
const (
	AppCreditControl uint32 = 4 // RFC 4006, used for Ro
	// AppBaseAccounting is RFC 6733 accounting, used for Rf (TS 32.299).
	AppBaseAccounting uint32 = 3
	CmdAccounting     uint32 = 271 // ACR/ACA

	ServiceContextIMS = "32260@3gpp.org"
)

// RFC 6733 accounting AVPs (Rf).
var (
	AcctInterimInterval    = def(85, 0, "Acct-Interim-Interval", Unsigned32, mand)
	AccountingRecordType   = def(480, 0, "Accounting-Record-Type", Enumerated, mand)
	AccountingRecordNumber = def(485, 0, "Accounting-Record-Number", Unsigned32, mand)
)

// RFC 4006 credit control AVPs.
var (
	CCSessionFailover            = def(418, 0, "CC-Session-Failover", Enumerated, mand)
	CCTime                       = def(420, 0, "CC-Time", Unsigned32, mand)
	CCServiceSpecificUnits       = def(417, 0, "CC-Service-Specific-Units", Unsigned64, mand)
	CreditControlFailureHandling = def(427, 0, "Credit-Control-Failure-Handling", Enumerated, mand)
	FinalUnitIndication          = def(430, 0, "Final-Unit-Indication", Grouped, mand)
	RequestedAction              = def(436, 0, "Requested-Action", Enumerated, mand)
	RequestedServiceUnit         = def(437, 0, "Requested-Service-Unit", Grouped, mand)
	ServiceIdentifier            = def(439, 0, "Service-Identifier", Unsigned32, mand)
	ValidityTime                 = def(448, 0, "Validity-Time", Unsigned32, mand)
	FinalUnitAction              = def(449, 0, "Final-Unit-Action", Enumerated, mand)
	MultipleServicesIndicator    = def(455, 0, "Multiple-Services-Indicator", Enumerated, mand)
	MultipleServicesCreditCtrl   = def(456, 0, "Multiple-Services-Credit-Control", Grouped, mand)
	ServiceContextID             = def(461, 0, "Service-Context-Id", UTF8String, mand)
)

// TS 32.299 IMS charging AVPs.
var (
	EventType                = def(823, v3, "Event-Type", Grouped, mand)
	SIPMethod                = def(824, v3, "SIP-Method", UTF8String, mand)
	EventAVP                 = def(825, v3, "Event", UTF8String, mand)
	RoleOfNode               = def(829, v3, "Role-Of-Node", Enumerated, mand)
	UserSessionID            = def(830, v3, "User-Session-Id", UTF8String, mand)
	CallingPartyAddress      = def(831, v3, "Calling-Party-Address", UTF8String, mand)
	CalledPartyAddress       = def(832, v3, "Called-Party-Address", UTF8String, mand)
	TimeStamps               = def(833, v3, "Time-Stamps", Grouped, mand)
	SIPRequestTimestamp      = def(834, v3, "SIP-Request-Timestamp", Time, mand)
	SIPResponseTimestamp     = def(835, v3, "SIP-Response-Timestamp", Time, mand)
	IMSChargingIdentifier    = def(841, v3, "IMS-Charging-Identifier", UTF8String, mand)
	CauseCode                = def(861, v3, "Cause-Code", Integer32, mand)
	NodeFunctionality        = def(862, v3, "Node-Functionality", Enumerated, mand)
	ServiceInformation       = def(873, v3, "Service-Information", Grouped, mand)
	IMSInformation           = def(876, v3, "IMS-Information", Grouped, mand)
	RequestedPartyAddress    = def(1251, v3, "Requested-Party-Address", UTF8String, mand)
	AccessNetworkInformation = def(1263, v3, "Access-Network-Information", OctetString, mand)
)

// Extra Rx AVPs (TS 29.214).
var (
	SIPForkingIndication = def(523, v3, "SIP-Forking-Indication", Enumerated, mand)
	ServiceURN           = def(525, v3, "Service-URN", OctetString, mand)
	ServiceInfoStatus    = def(527, v3, "Service-Info-Status", Enumerated, mand)
	AFRequestedData      = def(551, v3, "AF-Requested-Data", Unsigned32, opt)
)
