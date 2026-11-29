package customercontract

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const staffUnlockJSON = `{"actorSubject":"tenant-admin","subject":"ordinary-staff","staffId":"019f39c2-1738-7998-b5de-6d4214f614e4","expectedStaffVersion":7,"reason":"Locked out at shift start, identity confirmed in person"}`

func TestStaffAccountUnlockInputRequiresACleanBoundedReasonAndDistinctActor(t *testing.T) {
	var input StaffAccountUnlockInput
	require.NoError(t, json.Unmarshal([]byte(staffUnlockJSON), &input))
	require.Equal(t, int64(7), input.ExpectedStaffVersion)
	require.NotContains(t, input.String(), "Locked out")
	require.Equal(t, input.String(), input.GoString())
	for name, raw := range map[string]string{
		"missing reason":   strings.Replace(staffUnlockJSON, `,"reason":"Locked out at shift start, identity confirmed in person"`, "", 1),
		"empty reason":     strings.Replace(staffUnlockJSON, `"Locked out at shift start, identity confirmed in person"`, `""`, 1),
		"oversized reason": strings.Replace(staffUnlockJSON, `"Locked out at shift start, identity confirmed in person"`, `"`+strings.Repeat("r", 501)+`"`, 1),
		"padded reason":    strings.Replace(staffUnlockJSON, `"Locked out at shift start`, `" Locked out at shift start`, 1),
		"control reason":   strings.Replace(staffUnlockJSON, `shift start`, `shift\nstart`, 1),
		"self unlock":      strings.Replace(staffUnlockJSON, `"tenant-admin"`, `"ordinary-staff"`, 1),
		"recased key":      strings.Replace(staffUnlockJSON, `"reason"`, `"Reason"`, 1),
		"duplicate key":    strings.Replace(staffUnlockJSON, `"subject":"ordinary-staff"`, `"subject":"ordinary-staff","subject":"other-staff"`, 1),
		"unknown key":      strings.Replace(staffUnlockJSON, `"reason"`, `"password":"x","reason"`, 1),
		"zero version":     strings.Replace(staffUnlockJSON, `"expectedStaffVersion":7`, `"expectedStaffVersion":0`, 1),
		"bad staff id":     strings.Replace(staffUnlockJSON, `019f39c2-1738-7998-b5de-6d4214f614e4`, `staff`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, json.Unmarshal([]byte(raw), &input), ErrInvalid)
		})
	}
	require.NoError(t, json.Unmarshal([]byte(strings.Replace(staffUnlockJSON, `"Locked out at shift start, identity confirmed in person"`, `"`+strings.Repeat("r", 500)+`"`, 1)), &input))
}

func TestStaffAccountUnlockReceiptHasOnlyTheFourResults(t *testing.T) {
	var receipt StaffAccountUnlockReceipt
	for _, result := range []string{"completed", "not_locked", "rejected", "unavailable"} {
		require.NoError(t, json.Unmarshal([]byte(`{"commandId":"019f39c2-1738-7998-b5de-6d4214f614e0","result":"`+result+`"}`), &receipt))
	}
	for _, raw := range []string{
		`{"commandId":"019f39c2-1738-7998-b5de-6d4214f614e0","result":"processing"}`,
		`{"commandId":"019f39c2-1738-1998-b5de-6d4214f614e0","result":"completed"}`,
		`{"commandId":"019f39c2-1738-7998-b5de-6d4214f614e0","result":"completed","reason":"x"}`,
	} {
		require.ErrorIs(t, json.Unmarshal([]byte(raw), &receipt), ErrInvalid)
	}
}

func TestStaffAccountLockStateIsStrictAndAllowsUnlocked(t *testing.T) {
	var state StaffAccountLockState
	for _, raw := range []string{`{"subject":"ordinary-staff","locked":true}`, `{"subject":"ordinary-staff","locked":false}`} {
		require.NoError(t, json.Unmarshal([]byte(raw), &state))
	}
	require.False(t, state.Locked)
	for _, raw := range []string{
		`{"subject":"ordinary-staff"}`,
		`{"locked":true}`,
		`{"subject":"ordinary-staff","locked":null}`,
		`{"subject":"../other","locked":true}`,
		`{"subject":"ordinary-staff","locked":true,"email":"x"}`,
		`{"subject":"ordinary-staff","locked":true,"locked":false}`,
	} {
		require.ErrorIs(t, json.Unmarshal([]byte(raw), &state), ErrInvalid, raw)
	}
}
