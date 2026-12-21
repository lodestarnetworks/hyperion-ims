package accounts

import "testing"

func TestHomeVoiceRegistrationIdentity(t *testing.T) {
	uk := User{Username: "442079460123", Number: "442079460123"}
	named := User{Username: "desk.example", Number: "442079460124"}
	users := &Users{byName: map[string]User{uk.Username: uk, named.Username: named}, byNumber: map[string]string{uk.Number: uk.Username, named.Number: named.Username}}
	for _, tc := range []struct {
		user User
		id   string
		want bool
	}{
		{uk, uk.Username, true}, {uk, "+" + uk.Number, true}, {uk, "00442079460123", false}, {uk, "+441234", false}, {uk, "+" + named.Number, false},
		{named, named.Username, true}, {named, named.Number, true}, {named, "+" + named.Number, true}, {named, "Desk.example", false}, {named, "someone.else", false},
		{User{Username: "1001"}, "1001", true}, {User{Username: "1001"}, "+1001", false},
	} {
		if got := users.ownsRegistrationIdentity(tc.user, tc.id); got != tc.want {
			t.Errorf("%q registering %q: got %t want %t", tc.user.Username, tc.id, got, tc.want)
		}
	}
	other := User{Username: "+" + uk.Number}
	users.byName[other.Username] = other
	if users.ownsRegistrationIdentity(uk, other.Username) || users.ownsRegistrationIdentity(other, uk.Username) {
		t.Fatal("identity belonging to a different SIP username was treated as an alias")
	}
	if !users.ownsRegistrationIdentity(other, other.Username) {
		t.Fatal("exact SIP username lost ownership")
	}
}
