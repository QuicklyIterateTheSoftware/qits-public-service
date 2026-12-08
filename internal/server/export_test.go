package server

// SetHold makes every certificate check run hold inside its slot first.
func SetHold(f *Front, hold func()) { f.hold = hold }
