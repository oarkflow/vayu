package vayu

import (
	"encoding/binary"
	"fmt"
	"math"
)

// ---- Secured WASM plugin runtime (zero-dependency interpreter) ----
//
// A capability-sandboxed WebAssembly interpreter subset:
//   - No imports by default; host functions only via allowlist
//   - Fuel limit (instruction budget) prevents infinite loops
//   - Memory capped + bounds-checked on every access
//   - No filesystem/network/clock access from guest code
//   - Deterministic: same input -> same output
//
// Supported: i32/i64/f64 arithmetic, locals/globals, call, block/loop/
// if/br/br_if/return, memory load/store (i32/i64/f64), data segments,
// exports. This runs real .wasm modules compiled for numeric/transform
// workloads (e.g. request/response transformation, validation, pricing).

type WasmModule struct {
	types   []wasmType
	funcs   []wasmFunc
	exports map[string]int // name -> func index
	memory  []byte
	globals []uint64
}
type wasmType struct {
	params  []byte
	results []byte
}
type wasmFunc struct {
	typeIdx int
	locals  []byte
	code    []byte
	import_ string // "module.name" if imported
}

type WasmRuntime struct {
	Fuel      int                                     // instruction budget per call (default 1_000_000)
	MemoryCap int                                     // bytes (default 16 MiB)
	HostFuncs map[string]func(args []uint64) []uint64 // allowlist
}

func readLEB(b []byte, i *int) uint64 {
	var result uint64
	var shift uint
	for {
		if *i >= len(b) {
			return result
		}
		byte_ := b[*i]
		*i++
		result |= uint64(byte_&0x7f) << shift
		if byte_&0x80 == 0 {
			break
		}
		shift += 7
	}
	return result
}
func readSLEB(b []byte, i *int) int64 {
	var result int64
	var shift uint
	var byte_ byte
	for {
		if *i >= len(b) {
			break
		}
		byte_ = b[*i]
		*i++
		result |= int64(byte_&0x7f) << shift
		shift += 7
		if byte_&0x80 == 0 {
			break
		}
	}
	if shift < 64 && byte_&0x40 != 0 {
		result |= -1 << shift
	}
	return result
}

// LoadWasm parses + validates a .wasm module.
func LoadWasm(data []byte) (*WasmModule, error) {
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		return nil, fmt.Errorf("wasm: bad magic")
	}
	m := &WasmModule{exports: map[string]int{}, memory: make([]byte, 65536)}
	i := 8
	var codeBodies [][]byte
	var funcTypeIdx []int
	var imports []wasmFunc
	for i < len(data) {
		section := data[i]
		i++
		size := int(readLEB(data, &i))
		end := i + size
		if end > len(data) {
			return nil, fmt.Errorf("wasm: truncated section")
		}
		body := data[i:end]
		j := 0
		switch section {
		case 1: // types
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				j++ // 0x60
				np := int(readLEB(body, &j))
				params := append([]byte{}, body[j:j+np]...)
				j += np
				nr := int(readLEB(body, &j))
				results := append([]byte{}, body[j:j+nr]...)
				j += nr
				m.types = append(m.types, wasmType{params, results})
			}
		case 2: // imports
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				ml := int(readLEB(body, &j))
				mod := string(body[j : j+ml])
				j += ml
				nl := int(readLEB(body, &j))
				name := string(body[j : j+nl])
				j += nl
				kind := body[j]
				j++
				if kind == 0 {
					ti := int(readLEB(body, &j))
					imports = append(imports, wasmFunc{typeIdx: ti, import_: mod + "." + name})
				} else {
					return nil, fmt.Errorf("wasm: unsupported import kind %d", kind)
				}
			}
		case 3: // functions
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				funcTypeIdx = append(funcTypeIdx, int(readLEB(body, &j)))
			}
		case 5: // memory
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				flags := readLEB(body, &j)
				pages := int(readLEB(body, &j))
				if flags&1 != 0 {
					readLEB(body, &j)
				}
				if pages*65536 > len(m.memory) {
					m.memory = make([]byte, pages*65536)
				}
			}
		case 6: // globals (i64 const init subset)
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				j += 2 // type + mutability
				op := body[j]
				j++
				var v uint64
				if op == 0x42 || op == 0x41 {
					v = uint64(readSLEB(body, &j))
				} else if op == 0x44 {
					v = binary.LittleEndian.Uint64(body[j : j+8])
					j += 8
				}
				j++ // end
				m.globals = append(m.globals, v)
			}
		case 7: // exports
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				nl := int(readLEB(body, &j))
				name := string(body[j : j+nl])
				j += nl
				kind := body[j]
				j++
				idx := int(readLEB(body, &j))
				if kind == 0 {
					m.exports[name] = idx
				}
			}
		case 10: // code
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				sz := int(readLEB(body, &j))
				codeBodies = append(codeBodies, body[j:j+sz])
				j += sz
			}
		case 11: // data
			n := int(readLEB(body, &j))
			for k := 0; k < n; k++ {
				kind := readLEB(body, &j)
				if kind == 0 {
					op := body[j]
					j++
					var offset int
					if op == 0x41 {
						offset = int(readSLEB(body, &j))
					}
					j++ // end
					sz := int(readLEB(body, &j))
					if offset+sz <= len(m.memory) {
						copy(m.memory[offset:], body[j:j+sz])
					}
					j += sz
				} else {
					return nil, fmt.Errorf("wasm: unsupported data kind")
				}
			}
		}
		i = end
	}
	m.funcs = append(m.funcs, imports...)
	for idx, ti := range funcTypeIdx {
		fn := wasmFunc{typeIdx: ti}
		if idx < len(codeBodies) {
			body := codeBodies[idx]
			j := 0
			nLocals := int(readLEB(body, &j))
			for k := 0; k < nLocals; k++ {
				count := int(readLEB(body, &j))
				typ := body[j]
				j++
				for c := 0; c < count; c++ {
					fn.locals = append(fn.locals, typ)
				}
			}
			fn.code = body[j:]
		}
		m.funcs = append(m.funcs, fn)
	}
	return m, nil
}

// Call invokes an exported function with fuel/memory sandboxing.
func (rt *WasmRuntime) Call(m *WasmModule, name string, args ...uint64) ([]uint64, error) {
	idx, ok := m.exports[name]
	if !ok {
		return nil, fmt.Errorf("wasm: no export %q", name)
	}
	fuel := rt.Fuel
	if fuel == 0 {
		fuel = 1_000_000
	}
	memCap := rt.MemoryCap
	if memCap == 0 {
		memCap = 16 << 20
	}
	if len(m.memory) > memCap {
		return nil, fmt.Errorf("wasm: memory exceeds cap")
	}
	vm := &wasmVM{m: m, rt: rt, fuel: fuel}
	return vm.call(idx, args)
}

type wasmVM struct {
	m    *WasmModule
	rt   *WasmRuntime
	fuel int
}

func (vm *wasmVM) call(idx int, args []uint64) ([]uint64, error) {
	if idx >= len(vm.m.funcs) {
		return nil, fmt.Errorf("wasm: bad func index")
	}
	fn := vm.m.funcs[idx]
	if fn.import_ != "" {
		host, ok := vm.rt.HostFuncs[fn.import_]
		if !ok {
			return nil, fmt.Errorf("wasm: import %q not allowed (capability denied)", fn.import_)
		}
		return host(args), nil
	}
	locals := append(append([]uint64{}, args...), make([]uint64, len(fn.locals))...)
	var stack []uint64
	code := fn.code
	pc := 0
	// control stack: (kind, pc_at_block_start, stack_height, arity)
	type ctrl struct {
		kind   byte // 0 block, 1 loop, 2 if
		start  int
		height int
	}
	var ctrls []ctrl
	push := func(v uint64) { stack = append(stack, v) }
	pop := func() uint64 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v
	}
	skipToEnd := func() {
		depth := 1
		for pc < len(code) && depth > 0 {
			op := code[pc]
			pc++
			switch op {
			case 0x02, 0x03, 0x04:
				readLEB(code, &pc)
				depth++
			case 0x0b:
				depth--
			case 0x41, 0x42:
				readSLEB(code, &pc)
			case 0x43:
				pc += 4
			case 0x44:
				pc += 8
			case 0x20, 0x21, 0x22, 0x23, 0x24, 0x10, 0x0c, 0x0d:
				readLEB(code, &pc)
			case 0x28, 0x29, 0x2a, 0x2b, 0x2d, 0x36, 0x37, 0x38, 0x39, 0x3a:
				readLEB(code, &pc)
				readLEB(code, &pc)
			}
		}
	}
	_ = skipToEnd
	for pc < len(code) {
		vm.fuel--
		if vm.fuel < 0 {
			return nil, fmt.Errorf("wasm: fuel exhausted (sandbox limit)")
		}
		op := code[pc]
		pc++
		switch op {
		case 0x00: // unreachable
			return nil, fmt.Errorf("wasm: unreachable trap")
		case 0x01: // nop
		case 0x02: // block
			readLEB(code, &pc)
			ctrls = append(ctrls, ctrl{0, pc, len(stack)})
		case 0x03: // loop
			readLEB(code, &pc)
			ctrls = append(ctrls, ctrl{1, pc, len(stack)})
		case 0x04: // if
			readLEB(code, &pc)
			cond := pop()
			ctrls = append(ctrls, ctrl{2, pc, len(stack)})
			if cond == 0 {
				// skip to else/end
				depth := 1
				for pc < len(code) && depth > 0 {
					o := code[pc]
					if o == 0x02 || o == 0x03 || o == 0x04 {
						depth++
					} else if o == 0x0b {
						depth--
						if depth == 0 {
							pc++
							ctrls = ctrls[:len(ctrls)-1]
							break
						}
					} else if o == 0x05 && depth == 1 {
						pc++
						break
					}
					pc++
					// skip immediates crudely via skipToEnd logic would
					// misalign; use instruction-aware skip:
					switch o {
					case 0x02, 0x03, 0x04, 0x20, 0x21, 0x22, 0x23, 0x24, 0x10, 0x0c, 0x0d:
						readLEB(code, &pc)
					case 0x41, 0x42:
						readSLEB(code, &pc)
					case 0x43:
						pc += 4
					case 0x44:
						pc += 8
					case 0x28, 0x29, 0x2a, 0x2b, 0x2d, 0x36, 0x37, 0x38, 0x39, 0x3a:
						readLEB(code, &pc)
						readLEB(code, &pc)
					}
				}
			}
		case 0x05: // else: skip to end
			depth := 1
			for pc < len(code) && depth > 0 {
				o := code[pc]
				pc++
				switch o {
				case 0x02, 0x03, 0x04:
					readLEB(code, &pc)
					depth++
				case 0x0b:
					depth--
				case 0x41, 0x42:
					readSLEB(code, &pc)
				case 0x43:
					pc += 4
				case 0x44:
					pc += 8
				case 0x20, 0x21, 0x22, 0x23, 0x24, 0x10, 0x0c, 0x0d:
					readLEB(code, &pc)
				case 0x28, 0x29, 0x2a, 0x2b, 0x2d, 0x36, 0x37, 0x38, 0x39, 0x3a:
					readLEB(code, &pc)
					readLEB(code, &pc)
				}
			}
			if len(ctrls) > 0 {
				ctrls = ctrls[:len(ctrls)-1]
			}
		case 0x0b: // end
			if len(ctrls) == 0 {
				// function end
				nResults := 0
				if fn.typeIdx < len(vm.m.types) {
					nResults = len(vm.m.types[fn.typeIdx].results)
				}
				if len(stack) >= nResults {
					return append([]uint64{}, stack[len(stack)-nResults:]...), nil
				}
				return stack, nil
			}
			ctrls = ctrls[:len(ctrls)-1]
		case 0x0c, 0x0d: // br / br_if
			depth := int(readLEB(code, &pc))
			if op == 0x0d && pop() == 0 {
				break
			}
			target := ctrls[len(ctrls)-1-depth]
			if target.kind == 1 { // loop: jump back
				ctrls = ctrls[:len(ctrls)-depth]
				pc = target.start
			} else { // block/if: jump to its end
				// skip forward depth+1 ends
				ctrls = ctrls[:len(ctrls)-1-depth]
				d := depth + 1
				for pc < len(code) && d > 0 {
					o := code[pc]
					pc++
					switch o {
					case 0x02, 0x03, 0x04:
						readLEB(code, &pc)
						d++
					case 0x0b:
						d--
					case 0x41, 0x42:
						readSLEB(code, &pc)
					case 0x43:
						pc += 4
					case 0x44:
						pc += 8
					case 0x20, 0x21, 0x22, 0x23, 0x24, 0x10, 0x0c, 0x0d:
						readLEB(code, &pc)
					case 0x28, 0x29, 0x2a, 0x2b, 0x2d, 0x36, 0x37, 0x38, 0x39, 0x3a:
						readLEB(code, &pc)
						readLEB(code, &pc)
					}
				}
			}
		case 0x0f: // return
			nResults := 0
			if fn.typeIdx < len(vm.m.types) {
				nResults = len(vm.m.types[fn.typeIdx].results)
			}
			if len(stack) >= nResults {
				return append([]uint64{}, stack[len(stack)-nResults:]...), nil
			}
			return stack, nil
		case 0x10: // call
			callee := int(readLEB(code, &pc))
			nParams := 0
			if callee < len(vm.m.funcs) && vm.m.funcs[callee].typeIdx < len(vm.m.types) {
				nParams = len(vm.m.types[vm.m.funcs[callee].typeIdx].params)
			}
			callArgs := append([]uint64{}, stack[len(stack)-nParams:]...)
			stack = stack[:len(stack)-nParams]
			results, err := vm.call(callee, callArgs)
			if err != nil {
				return nil, err
			}
			stack = append(stack, results...)
		case 0x1a: // drop
			pop()
		case 0x20:
			push(locals[readLEB(code, &pc)])
		case 0x21:
			locals[readLEB(code, &pc)] = pop()
		case 0x22:
			idx := readLEB(code, &pc)
			locals[idx] = stack[len(stack)-1]
		case 0x23:
			push(vm.m.globals[readLEB(code, &pc)])
		case 0x24:
			vm.m.globals[readLEB(code, &pc)] = pop()
		case 0x28, 0x29, 0x2a, 0x2b, 0x2d: // i32/i64/f32/f64/u8 load
			readLEB(code, &pc)
			offset := int(readLEB(code, &pc))
			addr := int(uint32(pop())) + offset
			size := map[byte]int{0x28: 4, 0x29: 8, 0x2a: 4, 0x2b: 8, 0x2d: 1}[op]
			if addr < 0 || addr+size > len(vm.m.memory) {
				return nil, fmt.Errorf("wasm: memory access out of bounds")
			}
			var v uint64
			for i := 0; i < size; i++ {
				v |= uint64(vm.m.memory[addr+i]) << (8 * i)
			}
			push(v)
		case 0x36, 0x37, 0x38, 0x39, 0x3a: // stores
			readLEB(code, &pc)
			offset := int(readLEB(code, &pc))
			val := pop()
			addr := int(uint32(pop())) + offset
			size := map[byte]int{0x36: 4, 0x37: 8, 0x38: 4, 0x39: 8, 0x3a: 1}[op]
			if addr < 0 || addr+size > len(vm.m.memory) {
				return nil, fmt.Errorf("wasm: memory access out of bounds")
			}
			for i := 0; i < size; i++ {
				vm.m.memory[addr+i] = byte(val >> (8 * i))
			}
		case 0x41, 0x42:
			push(uint64(readSLEB(code, &pc)))
		case 0x43:
			push(uint64(binary.LittleEndian.Uint32(code[pc : pc+4])))
			pc += 4
		case 0x44:
			push(binary.LittleEndian.Uint64(code[pc : pc+8]))
			pc += 8
		default:
			if err := vm.arith(op, &stack); err != nil {
				return nil, err
			}
		}
	}
	return stack, nil
}

func (vm *wasmVM) arith(op byte, stack *[]uint64) error {
	s := *stack
	pop := func() uint64 { v := s[len(s)-1]; s = s[:len(s)-1]; return v }
	push := func(v uint64) { s = append(s, v) }
	defer func() { *stack = s }()
	bin := func(f func(a, b uint64) uint64) {
		b, a := pop(), pop()
		push(f(a, b))
	}
	cmp := func(f func(a, b uint64) bool) {
		b, a := pop(), pop()
		if f(a, b) {
			push(1)
		} else {
			push(0)
		}
	}
	switch op {
	// i32
	case 0x45:
		if uint32(pop()) == 0 {
			push(1)
		} else {
			push(0)
		}
	case 0x46:
		cmp(func(a, b uint64) bool { return uint32(a) == uint32(b) })
	case 0x47:
		cmp(func(a, b uint64) bool { return uint32(a) != uint32(b) })
	case 0x48:
		cmp(func(a, b uint64) bool { return int32(a) < int32(b) })
	case 0x49:
		cmp(func(a, b uint64) bool { return uint32(a) < uint32(b) })
	case 0x4a:
		cmp(func(a, b uint64) bool { return int32(a) > int32(b) })
	case 0x4b:
		cmp(func(a, b uint64) bool { return uint32(a) > uint32(b) })
	case 0x4c:
		cmp(func(a, b uint64) bool { return int32(a) <= int32(b) })
	case 0x4e:
		cmp(func(a, b uint64) bool { return int32(a) >= int32(b) })
	case 0x6a:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) + uint32(b)) })
	case 0x6b:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) - uint32(b)) })
	case 0x6c:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) * uint32(b)) })
	case 0x6d:
		bin(func(a, b uint64) uint64 { return uint64(int32(a) / int32(b)) })
	case 0x71:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) & uint32(b)) })
	case 0x72:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) | uint32(b)) })
	case 0x73:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) ^ uint32(b)) })
	case 0x74:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) << (uint32(b) % 32)) })
	case 0x76:
		bin(func(a, b uint64) uint64 { return uint64(uint32(a) >> (uint32(b) % 32)) })
	// i64
	case 0x50:
		if pop() == 0 {
			push(1)
		} else {
			push(0)
		}
	case 0x51:
		cmp(func(a, b uint64) bool { return a == b })
	case 0x52:
		cmp(func(a, b uint64) bool { return a != b })
	case 0x53:
		cmp(func(a, b uint64) bool { return int64(a) < int64(b) })
	case 0x55:
		cmp(func(a, b uint64) bool { return int64(a) > int64(b) })
	case 0x57:
		cmp(func(a, b uint64) bool { return int64(a) <= int64(b) })
	case 0x59:
		cmp(func(a, b uint64) bool { return int64(a) >= int64(b) })
	case 0x7c:
		bin(func(a, b uint64) uint64 { return a + b })
	case 0x7d:
		bin(func(a, b uint64) uint64 { return a - b })
	case 0x7e:
		bin(func(a, b uint64) uint64 { return a * b })
	case 0x7f:
		bin(func(a, b uint64) uint64 { return uint64(int64(a) / int64(b)) })
	case 0x83:
		bin(func(a, b uint64) uint64 { return a & b })
	case 0x84:
		bin(func(a, b uint64) uint64 { return a | b })
	case 0x85:
		bin(func(a, b uint64) uint64 { return a ^ b })
	case 0x86:
		bin(func(a, b uint64) uint64 { return a << (b % 64) })
	case 0x88:
		bin(func(a, b uint64) uint64 { return a >> (b % 64) })
	// f64
	case 0xa0:
		bin(func(a, b uint64) uint64 {
			return math.Float64bits(math.Float64frombits(a) + math.Float64frombits(b))
		})
	case 0xa1:
		bin(func(a, b uint64) uint64 {
			return math.Float64bits(math.Float64frombits(a) - math.Float64frombits(b))
		})
	case 0xa2:
		bin(func(a, b uint64) uint64 {
			return math.Float64bits(math.Float64frombits(a) * math.Float64frombits(b))
		})
	case 0xa3:
		bin(func(a, b uint64) uint64 {
			return math.Float64bits(math.Float64frombits(a) / math.Float64frombits(b))
		})
	// conversions
	case 0xa7: // i32.wrap_i64
		push(uint64(uint32(pop())))
	case 0xac: // i64.extend_i32_s
		push(uint64(int64(int32(pop()))))
	case 0xad: // i64.extend_i32_u
		push(uint64(uint32(pop())))
	default:
		return fmt.Errorf("wasm: unsupported opcode 0x%02x", op)
	}
	return nil
}

// ---- WASM request/response secured transform ----
//
// WasmTransform runs a guest "transform(ptr,len)->len" over request or
// response bytes in sandbox memory: guest sees only the bytes given,
// no host access. Use for secured edge transformation/validation.

func WasmTransform(module *WasmModule, rt *WasmRuntime, export string, opts ...WasmTransformOption) Middleware {
	cfg := WasmTransformConfig{MemoryOffset: 1024,
		TooLargeMessage: "body too large for wasm transform", TooLargeStatus: 413,
		ErrorPrefix: "wasm transform: ", BadLengthMessage: "wasm transform: bad length",
		ErrorStatus: 500}
	for _, o := range opts {
		o(&cfg)
	}
	return WasmTransformWithConfig(module, rt, export, cfg)
}

// WasmTransformWithConfig is the config-struct form (memory offset,
// messages, statuses, Skip/Enabled/ErrorHandler configurable).
func WasmTransformWithConfig(module *WasmModule, rt *WasmRuntime, export string, cfg WasmTransformConfig, opts ...WasmTransformOption) Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.MemoryOffset == 0 {
		cfg.MemoryOffset = 1024
	}
	if cfg.TooLargeMessage == "" {
		cfg.TooLargeMessage = "body too large for wasm transform"
	}
	if cfg.TooLargeStatus == 0 {
		cfg.TooLargeStatus = 413
	}
	if cfg.ErrorPrefix == "" {
		cfg.ErrorPrefix = "wasm transform: "
	}
	if cfg.BadLengthMessage == "" {
		cfg.BadLengthMessage = "wasm transform: bad length"
	}
	if cfg.ErrorStatus == 0 {
		cfg.ErrorStatus = 500
	}
	if rt == nil {
		rt = &WasmRuntime{}
	}
	offset := cfg.MemoryOffset
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			// copy request body into guest memory at offset
			body := c.Body()
			if len(body)+offset > len(module.memory) {
				return cfg.fail(c, Err(cfg.TooLargeStatus, cfg.TooLargeMessage))
			}
			copy(module.memory[offset:], body)
			results, err := rt.Call(module, export, uint64(offset), uint64(len(body)))
			if err != nil {
				return cfg.fail(c, Err(cfg.ErrorStatus, cfg.ErrorPrefix+err.Error()))
			}
			if len(results) > 0 {
				newLen := int(results[0])
				if newLen < 0 || offset+newLen > len(module.memory) {
					return cfg.fail(c, Err(cfg.ErrorStatus, cfg.BadLengthMessage))
				}
				cc := c.(*ctx)
				cc.body = append([]byte{}, module.memory[offset:offset+newLen]...)
			}
			return next(c)
		}
	}
}
