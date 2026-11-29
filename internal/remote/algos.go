//go:build !legacy

package remote

import "golang.org/x/crypto/ssh"

// sshAlgorithms returns every algorithm x/crypto implements, secure ones
// first. Network gear in the field often only speaks old algorithms; we are a
// read-only client, so accept them rather than fail to collect.
func sshAlgorithms() (kex, ciphers, macs, hostKeys []string) {
	sup, insec := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	return append(sup.KeyExchanges, insec.KeyExchanges...), append(sup.Ciphers, insec.Ciphers...),
		append(sup.MACs, insec.MACs...), append(sup.HostKeys, insec.HostKeys...)
}
