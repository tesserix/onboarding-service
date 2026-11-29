package api

import (
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/tesserix/onboarding-service/api/customercontract"
)

// unlockStaffAccount answers 200 with completed, not_locked or rejected, and
// 503 when unavailable: the caller retries the same command id (helivanta#855).
func (d Deps) unlockStaffAccount(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	tenant, command, ok := staffIdentityIDs(c)
	if !ok {
		return
	}
	var input customercontract.StaffAccountUnlockInput
	if c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery || staffMFABody(staffMFARaw(c), &input) != nil {
		abort(c, http.StatusBadRequest, "an exact unlock intent with a reason of 1 to 500 characters is required")
		return
	}
	receipt, err := d.Service.UnlockStaffAccount(c.Request.Context(), principalOf(c), tenant, command, input)
	if err != nil {
		d.respondStaffIdentityErr(c, err)
		return
	}
	c.JSON(http.StatusOK, receipt)
}

func (d Deps) getStaffAccountUnlock(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	tenant, command, ok := staffIdentityIDs(c)
	if !ok {
		return
	}
	query, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query["actor_subject"]) != 1 || query.Get("actor_subject") == "" || len(staffMFARaw(c)) != 0 {
		abort(c, http.StatusBadRequest, "exactly one initiating actor query and no body are required")
		return
	}
	receipt, err := d.Service.ReadStaffAccountUnlock(c.Request.Context(), principalOf(c), tenant, command, query.Get("actor_subject"))
	if err != nil {
		d.respondStaffIdentityErr(c, err)
		return
	}
	c.JSON(http.StatusOK, receipt)
}

// getStaffAccountLockState answers {subject, locked}; 404 hides another
// organisation's, a missing or a machine account; 503 when Zitadel is unavailable.
func (d Deps) getStaffAccountLockState(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if expected, present := c.Request.Header[http.CanonicalHeaderKey("X-Expected-Product-Key")]; present && (len(expected) != 1 || expected[0] != principalOf(c).ProductKey) {
		abort(c, http.StatusNotFound, "not found")
		return
	}
	tenant, ok := orgID(c)
	if !ok {
		return
	}
	query, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query["actor_subject"]) != 1 || query.Get("actor_subject") == "" || len(staffMFARaw(c)) != 0 {
		abort(c, http.StatusBadRequest, "exactly one initiating actor query and no body are required")
		return
	}
	state, err := d.Service.ReadStaffAccountLockState(c.Request.Context(), principalOf(c), tenant, query.Get("actor_subject"), c.Param("subject"))
	if err != nil {
		d.respondStaffIdentityErr(c, err)
		return
	}
	c.JSON(http.StatusOK, state)
}
