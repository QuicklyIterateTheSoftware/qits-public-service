package server

import "time"

// SetHold makes every certificate check run hold inside its slot first.
func SetHold(f *Front, hold func()) { f.hold = hold }

// SetClock gives f the clock of the reserve's wait times.
func SetClock(f *Front, now func() time.Time) { f.now = now }

// WaitProtected is how long a place of a source's reserve is kept.
const WaitProtected = waitProtected
