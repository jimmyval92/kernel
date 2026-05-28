make run

make sandbox-agent // +1 sandbox agent (ok_sand_ key)
make sandbox-hitl
make sandbox-test // HITL → escalate → auto-reject

make demo-activate // ONLY unlocks prod — auto-detects acme, no data injection

make demo-register-agent // prod agent (ok_live_ key)
make demo-test-1 / demo-test-2 / demo-test-hitl / demo-approve-last
make demo-hijack-1 / -2 / -3 (or demo-hijack for batch)
