//go:build auditpoc

package ompwasmfreeze

// handSpinWasm builds a minimal wasm module BY HAND (same technique as the
// repo's own agent_test.go echoWASM fixture):
//   - exports "salp_on_http_request" (7 i32 params, i32 result) that loops forever
//   - NO start section, NO _start, NO WASI imports
//
// Consequence: the module is never closed by proc_exit, so an interrupt observed
// during a call is deadline-driven, not closed-module detection.
func handSpinWasm() []byte {
	b := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, data []byte) {
		b = append(b, id, byte(len(data)))
		b = append(b, data...)
	}
	// type section: one func type (param i32 x7) -> (result i32)
	section(1, []byte{1, 0x60, 7, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	// function section: one function, type index 0
	section(3, []byte{1, 0})
	// memory section: one memory, min 1 page
	section(5, []byte{1, 0, 1})
	// export section: "salp_on_http_request" -> func 0; "memory" -> memory 0
	name := []byte("salp_on_http_request")
	exp := []byte{2}
	exp = append(exp, byte(len(name)))
	exp = append(exp, name...)
	exp = append(exp, 0, 0)
	exp = append(exp, 6, 'm', 'e', 'm', 'o', 'r', 'y', 2, 0)
	section(7, exp)
	// code section: one body.
	// body = locals(0) + block(void) + loop(void) + br 0 + end + end + i32.const 0 + end
	body := []byte{
		0x00,       // no local groups
		0x02, 0x40, // block (void)
		0x03, 0x40, // loop (void)
		0x0c, 0x00, // br 0
		0x0b,       // end loop
		0x0b,       // end block
		0x41, 0x00, // i32.const 0
		0x0b, // end function
	}
	code := []byte{1, byte(len(body))}
	code = append(code, body...)
	section(10, code)
	return b
}
