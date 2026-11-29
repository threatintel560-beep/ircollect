package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ircollect/internal/mulderprep"
	"ircollect/internal/seal"
)

func runMulderPrep(args []string) error {
	fs := newFlags("mulder-prep")
	out := fs.String("out", "", "new, empty folder for the Mulder evidence (required)")
	decode := fs.Bool("decode", true, "restore neutralised files into quarantine/ (do this only in an isolated lab)")
	copyAcq := fs.Bool("copy", false, "copy disk images and memory dumps instead of hard-linking them")
	force := fs.Bool("force", false, "export even if verification reports problems (they are listed in MULDER.md)")
	brief := fs.String("briefing", "", "file with background to put at the top of MULDER.md")
	questions := fs.String("questions", "", "file with investigation questions, one per line")
	caseID := fs.String("case", "", "Mulder case ID (default: the ircollect case of the first package)")
	model := fs.String("model", "openai/glm-5.3", "model for the generated run commands (LiteLLM name)")
	ids := identityFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() == 0 {
		return errors.New("usage: ircollect mulder-prep --out <new folder> <store | package.zip | acquisition folder>...")
	}
	read := func(p string) (string, error) {
		if p == "" {
			return "", nil
		}
		b, err := os.ReadFile(p)
		return string(b), err
	}
	bText, err := read(*brief)
	if err != nil {
		return err
	}
	qText, err := read(*questions)
	if err != nil {
		return err
	}
	inputs := fs.Args()
	sealed := findSealed(inputs)
	if len(sealed) > 0 {
		if *ids == "" {
			return fmt.Errorf("%d sealed package(s) found: pass --identity with the lab identity file", len(sealed))
		}
		idents, err := seal.LoadIdentities(splitList(*ids))
		if err != nil {
			return err
		}
		tmp, err := os.MkdirTemp("", "ircollect-opened-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		for _, p := range sealed {
			dst := filepath.Join(tmp, strings.TrimSuffix(filepath.Base(p), seal.Suffix))
			sum, err := seal.OpenFile(p, dst, idents)
			if err != nil {
				return err
			}
			if m, _ := seal.ReadMeta(p); m != nil && m.PlainSHA256 != "" && m.PlainSHA256 != sum {
				return fmt.Errorf("%s: decrypted hash does not match the sealed record", p)
			}
			fmt.Printf("  opened %s\n", filepath.Base(p))
		}
		inputs = append(inputs, tmp)
	}
	idx, err := mulderprep.Run(mulderprep.Options{Inputs: inputs, Out: *out, Decode: *decode, Copy: *copyAcq, Force: *force,
		Briefing: bText, Questions: qText, Progress: func(m string) { fmt.Println("  " + m) }})
	if err != nil {
		return err
	}
	cid := *caseID
	if cid == "" {
		for _, s := range idx.Sources {
			if len(s.Cases) > 0 {
				cid = s.Cases[0]
				break
			}
		}
	}
	abs, _ := filepath.Abs(*out)
	if err := writeRunSheet(abs, cid, *model); err != nil {
		return err
	}
	fmt.Printf("\n  Mulder evidence folder: %s\n  Sources: %d   Files: %d\n", abs, len(idx.Sources), len(idx.Files))
	if len(idx.Integrity) > 0 {
		fmt.Printf("  ! %d integrity problem(s) were found and are listed in MULDER.md\n", len(idx.Integrity))
	}
	fmt.Printf("  Next: read %s\n", filepath.Join(abs, "RUN-MULDER.txt"))
	return nil
}

// writeRunSheet writes RUN-MULDER.txt and a LiteLLM config for local models.
// Both are .txt/.yaml so Mulder's catalog ignores them.
func writeRunSheet(dir, caseID, model string) error {
	litellm := `# LiteLLM routing for locally hosted models (vLLM or SGLang, OpenAI-compatible API).
# Start the model servers first, e.g.:
#   vllm serve zai-org/GLM-5.3 --served-model-name glm-5.3 --port 8001 --enable-auto-tool-choice --tool-call-parser glm45
#   vllm serve deepseek-ai/DeepSeek-V4.1-Flash --served-model-name deepseek-v4.1-flash --port 8002 --enable-auto-tool-choice --tool-call-parser deepseek_v3
# Check model names, ports and tool-call parsers against your deployment.
model_list:
  - model_name: glm-5.3
    litellm_params:
      model: openai/glm-5.3
      api_base: http://host.docker.internal:8001/v1
      api_key: "none"
  - model_name: deepseek-v4.1-flash
    litellm_params:
      model: openai/deepseek-v4.1-flash
      api_base: http://host.docker.internal:8002/v1
      api_key: "none"
# Leave general_settings.master_key unset: Mulder sets LITELLM_MASTER_KEY itself.
`
	if err := os.WriteFile(filepath.Join(dir, "litellm-local.yaml"), []byte(litellm), 0o600); err != nil {
		return err
	}
	bare := strings.TrimPrefix(model, "openai/")
	sheet := fmt.Sprintf(`Running Mulder on this evidence
================================

Case ID: %[1]s
Evidence folder: %[2]s

1. Verify nothing changed since export (optional):
     every file in ircollect-index.json has its SHA-256; 'ircollect verify' on the
     original store re-checks the source packages.

2. Install the ircollect extension into Mulder once (adds index_ircollect_hives,
   index_ircollect_text, index_ircollect_findings, ircollect_sources,
   ircollect_custody):
     ircollect-repo/integrations/mulder/install.sh <path to your mulder checkout>
   then rebuild the container (docker build -t mulder-ircollect .) or reinstall
   the package (pipx install --force <mulder checkout>).

3a. Container, Anthropic API:
     docker run -it --cap-add SYS_ADMIN --device /dev/fuse \
       -v "%[2]s":/evidence:ro \
       -v ~/mulder-cases:/home/mulder/.mulder/cases \
       -e ANTHROPIC_API_KEY \
       mulder-ircollect mulder investigate /evidence %[1]s

3b. Container, local models (GLM / DeepSeek on vLLM or SGLang):
     docker run -it --cap-add SYS_ADMIN --device /dev/fuse \
       --add-host host.docker.internal:host-gateway \
       -v "%[2]s":/evidence:ro \
       -v ~/mulder-cases:/home/mulder/.mulder/cases \
       mulder-ircollect mulder investigate /evidence %[1]s \
         --proxy-config /evidence/litellm-local.yaml \
         --model %[3]s
     To give the executor role the faster model:
         --planner-model glm-5.3 --analyst-model glm-5.3 --executor-model deepseek-v4.1-flash

4. Results: ~/mulder-cases/%[1]s (report, IOC export, ATT&CK layer, audit log).
   Check each finding's cited paths against ircollect-index.json before it goes
   into a report (ircollect_custody does this from inside Mulder).

Notes
- Mulder's own benchmark found open-weight models well behind frontier models
  on exact answers. Measure your models on a labelled case before relying on them.
- quarantine/ holds restored, possibly malicious files. Keep this folder in an
  isolated analysis environment.
`, caseID, dir, bare)
	return os.WriteFile(filepath.Join(dir, "RUN-MULDER.txt"), []byte(sheet), 0o600)
}

func findSealed(inputs []string) []string {
	var out []string
	for _, in := range inputs {
		filepath.WalkDir(in, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".zip"+seal.Suffix) {
				out = append(out, p)
			}
			return nil
		})
	}
	return out
}
