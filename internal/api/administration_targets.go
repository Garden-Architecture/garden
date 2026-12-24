package api

// Organisation administration remains opt-in; governance still rechecks the
// authenticated manager or approver against the exact target on every action.
func allowedAdministrationTarget(target string, organisation bool) bool {
	return target == "product" || organisation && target == "organisation"
}

// Decision observation administration remains opt-in and limited to exact
// Decision observation target changes; it does not broaden other targets.
func allowedDecisionAdministrationTarget(target string, organisation, decision bool) bool {
	return allowedAdministrationTarget(target, organisation) || decision && target == "decision"
}
