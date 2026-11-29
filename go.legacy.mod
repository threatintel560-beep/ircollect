// Module file for the legacy Windows build (Windows 7 SP1, 8.1, Server 2008 R2,
// 2012/2012 R2). Go 1.20 is the last toolchain that targets them, so the
// dependencies are pinned to the newest releases that still build with it.
// Build: scripts/build-kit.sh builds it with (GOTOOLCHAIN=local go1.20.14 build -tags legacy -modfile=go.legacy.mod)
module ircollect

go 1.20

require (
	filippo.io/age v1.2.1
	golang.org/x/crypto v0.33.0
	golang.org/x/sys v0.30.0
	golang.org/x/term v0.29.0
	gopkg.in/yaml.v3 v3.0.1
	www.velocidex.com/golang/go-ntfs v0.2.1
)

require (
	github.com/Velocidex/json v0.0.0-20220224052537-92f3c0326e5a // indirect
	github.com/Velocidex/ordereddict v0.0.0-20230909174157-2aa49cc5d11d // indirect
	github.com/Velocidex/yaml/v2 v2.2.8 // indirect
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/kr/text v0.2.0 // indirect
)
