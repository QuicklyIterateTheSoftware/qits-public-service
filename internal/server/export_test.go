package server

import "time"

// SetHold makes every certificate check run hold inside its slot first.
func SetHold(f *Front, hold func()) { f.hold = hold }

// SetChecked makes every certificate check run checked after its end.
func SetChecked(f *Front, checked func()) { f.checked = checked }

// SetAfterCheck replaces how long a registration has after its check.
func SetAfterCheck(f *Front, d time.Duration) { f.afterCheck = d }

// SetClock gives f the clock of a registration's waits (Front.clock).
func SetClock(f *Front, now func() time.Time) { f.now = now }

// WaitProtected is how long a place of a source's reserve is kept.
const WaitProtected = waitProtected

// FlightGap and CheckedGrace: see flightGap and checkedGrace.
const (
	FlightGap    = flightGap
	CheckedGrace = checkedGrace
)
