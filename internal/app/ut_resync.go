package app

import (
	"context"
	"fmt"
)

// utResync asks the HSS for a GBA bootstrapping vector after the
// handset's USIM found the sequence number out of range: the MAR carries
// RAND||AUTS in its SIP-Authorization AVP (TS 29.229) so that the HSS
// resynchronises (TS 33.102 §6.3.5) before it makes the vector.
func (a *App) utResync(ctx context.Context, impi string, data []byte) ([]byte, []byte, []byte, []byte, error) {
	if a.S == nil {
		return nil, nil, nil, nil, fmt.Errorf("no S-CSCF to reach the HSS")
	}
	impu := "sip:" + impi
	if ids := a.S.Reg.ByIMPI(impi); len(ids) > 0 {
		impu = ids[0]
	}
	maa, err := a.S.Cx.MAR(ctx, impi, impu, a.Env.Cfg().SCSCF.Name, "Digest-AKAv1-MD5", 1, data)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !maa.Result.Success() || len(maa.Items) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("HSS: %s", maa.Result.String())
	}
	it := maa.Items[0]
	return it.Authenticate, it.Authorization, it.CK, it.IK, nil
}
