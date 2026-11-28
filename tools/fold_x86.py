"""Conservative independent decoder for ordinary 32-bit folded function bodies.

Only recognized legacy encodings are admitted. Unknown encodings refuse folded
verification; they do not affect physical exports. This decoder is separate from
the native Zydis analysis and does not consume package disassembly or joins.
"""
import collections
import struct


def check_body(image, start, size, references, function_entries, absolute_targets=()):
    data = image.read(start, size)
    fields = {int(r['source'], 0): r for r in references if r['state'] == 'accepted'
              and start <= int(r['source'], 0) < start + size}
    pending, visited, used, covered = collections.deque([0]), set(), set(), set()

    def fail(text):
        raise ValueError(f"Independent i386 fold check at RVA {start:#x}: {text}")

    def need(at, kind):
        r = fields.get(start + at)
        if not r or r['kind'] != kind:
            fail(f"missing required original {kind} reference at {start + at:#x}")
        covered.add(start + at)

    while pending:
        begin = pending.popleft()
        if begin in visited:
            continue
        visited.add(begin)
        if len(visited) > 16384 or not 0 <= begin < size:
            fail("control-flow bound")
        at, word, address_fields = begin, 4, []
        thread_relative = False
        memory_absolute = False

        def take(count):
            nonlocal at
            if count < 0 or at + count > size or at + count - begin > 15:
                fail("truncated/oversized instruction")
            result = data[at:at + count]
            at += count
            return result

        op = take(1)[0]
        prefixes = 0
        while op in (0x66, 0x67, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0xf0, 0xf2, 0xf3):
            prefixes += 1
            if prefixes > 14 or op == 0x67 or op in (0x64, 0x65) and not absolute_targets:
                fail("unsupported address-size or EH/TLS segment dependency")
            if op in (0x64, 0x65): thread_relative = True
            if op == 0x66:
                word = 2
            op = take(1)[0]

        def immediate(count):
            if count == 4:
                address_fields.append(at)
            take(count)

        def modrm():
            nonlocal memory_absolute
            value = take(1)[0]
            mod, reg, rm = value >> 6, (value >> 3) & 7, value & 7
            memory_absolute = mod == 0 and rm == 5
            displacement = 4 if mod == 2 or mod == 0 and rm == 5 else 1 if mod == 1 else 0
            if mod != 3 and rm == 4:
                sib = take(1)[0]
                memory_absolute = mod == 0 and sib & 0x3f == 0x25
                if mod == 0 and sib & 7 == 5:
                    displacement = 4
            if displacement == 4:
                address_fields.append(at)
            take(displacement)
            return reg

        flow, relative = 'next', None
        if op in (0xe8, 0xe9, 0xeb) or 0x70 <= op <= 0x7f or 0xe0 <= op <= 0xe3:
            width = word if op in (0xe8, 0xe9) else 1
            if width not in (1, 4):
                fail("unsupported relative width")
            field = at
            displacement = int.from_bytes(take(width), 'little', signed=True)
            relative = (field, width, at + displacement)
            flow = 'call' if op == 0xe8 else 'jump' if op in (0xe9, 0xeb) else 'conditional'
        elif op == 0x0f:
            second = take(1)[0]
            if 0x80 <= second <= 0x8f:
                if word != 4:
                    fail("unsupported relative width")
                field = at
                displacement = int.from_bytes(take(4), 'little', signed=True)
                relative, flow = (field, 4, at + displacement), 'conditional'
            elif second in (0x31, 0xa2):
                pass
            elif second in (0x70, 0x71, 0x72, 0x73, 0xa4, 0xac, 0xba, 0xc2, 0xc4, 0xc5, 0xc6):
                modrm(); immediate(1)
            elif (0x10 <= second <= 0x17 or 0x28 <= second <= 0x2f or 0x40 <= second <= 0x6f
                  or 0x90 <= second <= 0x9f or second in (0x1f, 0xa3, 0xa5, 0xab, 0xad, 0xaf,
                      0xb0, 0xb1, 0xb3, 0xb6, 0xb7, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc3)):
                modrm()
            else:
                fail(f"unsupported two-byte opcode {second:#x}")
        elif op in (0xc3, 0xc2):
            if op == 0xc2:
                take(2)
            flow = 'return'
        elif op < 0x40 and op & 7 <= 3:
            modrm()
        elif op < 0x40 and op & 7 in (4, 5):
            immediate(1 if op & 7 == 4 else word)
        elif op in (0x69, 0x6b, 0x80, 0x81, 0x82, 0x83, 0xc0, 0xc1, 0xc6, 0xc7):
            reg = modrm()
            if op == 0xc7 and reg != 0:
                fail("unsupported C7 extension")
            immediate(word if op in (0x69, 0x81, 0xc7) else 1)
        elif op in (0xf6, 0xf7):
            if modrm() in (0, 1):
                immediate(word if op == 0xf7 else 1)
        elif op == 0xff:
            if modrm() in (3, 4, 5):
                fail("indirect/far transfer or dispatch dependency")
        elif op in (0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8d, 0x8f, 0xd0, 0xd1, 0xd2, 0xd3, 0xfe):
            modrm()
        elif 0xd8 <= op <= 0xdf:
            # Saved x87 environment can expose the original instruction address.
            reg = modrm()
            if op == 0xd9 and reg in (4, 6) or op == 0xdd and reg in (4, 6):
                fail("x87 environment/address dependency")
        elif op == 0x68 or 0xb8 <= op <= 0xbf or op == 0xa9:
            immediate(word)
        elif op in (0x6a, 0xa8, 0xcd) or 0xb0 <= op <= 0xb7:
            immediate(1)
        elif 0xa0 <= op <= 0xa3:
            memory_absolute = True
            immediate(4)
        elif op == 0xc8:
            take(3)
        elif (0x40 <= op <= 0x61 or 0x90 <= op <= 0x99 or op in (0x9c, 0x9d, 0xc9, 0xfc, 0xfd)
              or 0xa4 <= op <= 0xa7 or 0xaa <= op <= 0xaf):
            pass
        else:
            fail(f"unsupported opcode {op:#x}")
        if any(i in used for i in range(begin, at)):
            fail("branch enters an instruction")
        used.update(range(begin, at))
        if thread_relative:
            if word != 4 or not memory_absolute or len(address_fields) != 1:
                fail("unsupported indexed or narrow thread-relative operand")
            reference = fields.get(start + address_fields[0])
            if not reference or reference["target"] not in absolute_targets:
                fail("thread-relative operand lacks an accepted fixed reference")
        for field in address_fields:
            value = struct.unpack_from('<I', data, field)[0]
            reference = fields.get(start + field)
            if (reference and reference["target"] in absolute_targets) or (not thread_relative and image.base <= value < image.base + image.size):
                need(field, 'dir32')
        if relative:
            field, width, target = relative
            internal = 0 <= target < size
            if not internal or flow == 'call' or start + field in fields:
                if width != 4:
                    fail("external short transfer")
                need(field, 'rel32')
            if flow == 'call' and internal and target != 0:
                fail("internal subroutine/call-pop dependency")
            if flow in ('jump', 'conditional'):
                if internal:
                    pending.append(target)
                elif flow == 'conditional' or start + target not in function_entries:
                    fail("detached code/shared tail")
        if flow not in ('return', 'jump'):
            if at >= size:
                fail("fallthrough crosses established extent")
            pending.append(at)
    if set(fields) != covered:
        fail("accepted fields are not decoded address operands")
    if any(byte not in (0x90, 0xcc) for i, byte in enumerate(data) if i not in used):
        fail("unproved unreachable code or inline data")
