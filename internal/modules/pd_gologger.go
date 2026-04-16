package modules

import (
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

// silenceProjectDiscoveryLogs suppresses httpx/subfinder console lines. Those tools use
// gologger.Silent() for per-host output; with the default MaxLevel (Info), Silent events
// still pass the level filter and corrupt bubbletea alt-screen output.
func silenceProjectDiscoveryLogs() func() {
	gologger.DefaultLogger.SetMaxLevel(levels.LevelFatal)
	return func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	}
}

// suppressGologgerStdout sets max level so gologger.Silent() lines are dropped (see silenceProjectDiscoveryLogs).
// Subfinder's NewRunner calls ConfigureOutput, which sets LevelSilent when options.Silent is true and re-enables per-line stdout.
func suppressGologgerStdout() {
	gologger.DefaultLogger.SetMaxLevel(levels.LevelFatal)
}
