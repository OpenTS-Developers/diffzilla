"""Builds the synthetic Harbor project used for GUI reviews and curated screenshots.

The sources are freestanding and the resulting images are never executed. It writes
src/, original/ (image, map, objects), rebuilt/ (objects, image, map), project/ and
inputs.json under --out. REBUILT selects small source differences so every diff
kind appears: changed operands, inserted and removed instructions, a whole unit
built at /Od, changed data, and one symbol present on one side only.

Run it where the x86 MSVC tools are on PATH, or pass --tools with their directory.
Then render the windows with the diffzilla_gui_capture target.
"""
import argparse
import random
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
COMMON = ["/nologo", "/c", "/X", "/W0", "/Oy-", "/GS-", "/Gy", "/Gw", "/GF", "/Zl", "/arch:IA32", "/Oi-", "/EHs-c-", "/GR-"]
LINK_ARGS = ["/nologo", "/machine:x86", "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
             "/base:0x400000", "/dynamicbase:no", "/incremental:no", "/opt:noref", "/opt:noicf", "/safeseh:no"]
SOURCES = {}


def pathfind():
    rng = random.Random(11)
    out = ["extern int g_tick;", "extern int g_map_cells[256];", "int cost_of(int cell);", ""]
    names = ["open_list_push", "open_list_pop", "heuristic", "neighbor_cost", "trace_back", "smooth_path", "cell_blocked",
             "cell_slope", "visit_cell", "reset_search", "expand_node", "path_length", "path_turns", "clip_to_map"]
    for name in names:
        a, b, c = rng.randint(2, 40), rng.randint(3, 17), rng.randint(1, 255)
        out.append(f"""int {name}(int cell, int depth)
{{
    int total = {a};
    int step;
    for (step = 0; step < depth; ++step) {{
        int here = g_map_cells[(cell + step * {b}) & 255];
        if (here > {c})
            total += cost_of(here) * {b};
        else if (here == {c % 7})
            total -= here >> 2;
        else
            total ^= g_tick + step;
    }}
    return total + {c};
}}
""")
    out.append("""int find_path(int from, int to, int limit)
{
    int best = 0x7fffffff;
    int cell = from;
    int depth;
    for (depth = 0; depth < limit; ++depth) {
        int a = expand_node(cell, depth);
        int b = heuristic(cell, to);
#ifdef REBUILT
        int c = neighbor_cost(cell, depth + 1) + path_turns(cell, 2);
#else
        int c = neighbor_cost(cell, depth);
#endif
        if (a + b + c < best) {
            best = a + b + c;
#ifdef REBUILT
            cell = (cell + 3) & 255;
#else
            cell = (cell + 1) & 255;
#endif
        }
        if (cell == to)
            break;
        if (cell_blocked(cell, depth)) {
            visit_cell(cell, depth);
            cell = clip_to_map(cell + 16, depth);
        }
        g_tick += smooth_path(cell, 2);
    }
    return best + path_length(cell, 3);
}
""")
    return "\n".join(out)


def unit_ai():
    out = ["extern int g_tick;", "extern const int g_weapon_range[16];", "extern const char *const g_order_names[8];",
           "int find_path(int from, int to, int limit);", "int cost_of(int cell);", ""]
    names = ["order_idle", "order_move", "order_attack", "order_guard", "order_harvest", "order_retreat", "order_deploy",
             "order_repair"]
    for index, name in enumerate(names):
        out.append(f"""int {name}(int unit, int arg)
{{
    if (unit & {index + 1})
        return find_path(unit, arg, {index + 4}) + {index * 7};
    return cost_of(arg) - g_weapon_range[{index}];
}}
""")
    out.append("""int ai_dispatch(int unit, int order, int arg)
{
    switch (order) {
    case 0: return order_idle(unit, arg);
    case 1: return order_move(unit, arg);
    case 2: return order_attack(unit, arg);
    case 3: return order_guard(unit, arg);
    case 4: return order_harvest(unit, arg);
    case 5: return order_retreat(unit, arg);
    case 6: return order_deploy(unit, arg);
    default: return order_repair(unit, arg);
    }
}

int ai_score_target(int unit, int target)
{
    int score = g_weapon_range[unit & 15] - cost_of(target);
#ifdef REBUILT
    score += g_tick & 3;
#endif
    if (target & 1)
        score *= 2;
    return score + g_order_names[target & 7][0];
}
""")
    return "\n".join(out)


def render():
    rng = random.Random(23)
    out = ["extern unsigned char g_scratch[4096];", "extern int g_tick;", ""]
    names = ["blit_span", "blit_sprite", "shade_span", "clear_rect", "draw_line", "draw_box", "fade_palette", "cycle_palette",
             "scale_span", "clip_span"]
    for name in names:
        a, b = rng.randint(2, 64), rng.randint(1, 31)
        out.append(f"""int {name}(int x, int width, int color)
{{
    int n;
    int sum = {a};
    for (n = 0; n < width; ++n) {{
        g_scratch[(x + n) & 4095] = (unsigned char)(color + n * {b});
        sum += g_scratch[(x + n * {b}) & 4095];
    }}
    return sum + (g_tick & {b});
}}
""")
    return "\n".join(out)


VEHICLE = """extern "C" int g_tick;
extern "C" int cost_of(int cell);

class Vehicle {
public:
    int x, y, health, facing;
    int update(int step);
    int move_to(int cell);
    int turn_towards(int cell);
    int take_damage(int amount);
    int fire_at(Vehicle *other);
    int is_idle() const;
    static Vehicle *spawn(int kind);
};

static Vehicle g_pool[4];

int Vehicle::update(int step)
{
    x += step;
    y -= step / 2;
    return x * y + health;
}
int Vehicle::move_to(int cell)
{
    int cost = cost_of(cell);
    x = cell & 255;
    y = cell >> 8;
#ifdef REBUILT
    facing = cell & 7;
#endif
    return cost + facing;
}
int Vehicle::turn_towards(int cell)
{
    int delta = (cell & 7) - facing;
    if (delta > 4) delta -= 8;
    if (delta < -4) delta += 8;
    facing = (facing + delta) & 7;
    return delta;
}
int Vehicle::take_damage(int amount)
{
    health -= amount;
    return health <= 0;
}
int Vehicle::fire_at(Vehicle *other)
{
#ifdef REBUILT
    int range = (x - other->x) + (y - other->y) + 1;
#else
    int range = (x - other->x) + (y - other->y);
#endif
    if (range > 12) return 0;
    return other->take_damage(range + g_tick % 5);
}
int Vehicle::is_idle() const
{
    return health > 0 && facing == 0;
}
Vehicle *Vehicle::spawn(int kind)
{
    Vehicle *made = &g_pool[kind & 3];
    made->health = 100 + kind * 10;
    made->facing = 0;
    return made;
}
extern "C" int vehicle_tick(int kind)
{
    Vehicle *one = Vehicle::spawn(kind);
    Vehicle *two = Vehicle::spawn(kind + 1);
    one->move_to(kind * 3);
    one->turn_towards(kind);
    one->update(kind);
    return one->fire_at(two) + two->is_idle();
}
"""

TABLES = """int order_idle(int unit, int arg);
int order_move(int unit, int arg);
int order_attack(int unit, int arg);
int order_guard(int unit, int arg);

const int g_weapon_range[16] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43,
#ifdef REBUILT
    48,
#else
    47,
#endif
    53};
const char *const g_order_names[8] = {"idle", "move", "attack", "guard", "harvest", "retreat", "deploy", "repair"};
int (*const g_order_table[4])(int, int) = {order_idle, order_move, order_attack, order_guard};
const char g_title[] =
#ifdef REBUILT
    "Harbor Rebuilt";
#else
    "Harbor Original";
#endif
const unsigned short g_palette[32] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
int g_map_cells[256];
int g_tick = 1;
#ifdef REBUILT
int g_rebuilt_only = 7;
#else
const int g_original_only = 9;
#endif
"""

ENTRY = """__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long which);
__declspec(dllimport) int __stdcall WriteFile(void *file, const void *buffer, unsigned long size,
                                              unsigned long *written, void *overlapped);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int code);
void __stdcall Sleep(unsigned long milliseconds);

int ai_dispatch(int unit, int order, int arg);
int ai_score_target(int unit, int target);
int vehicle_tick(int kind);
int blit_sprite(int x, int width, int color);
int draw_box(int x, int width, int color);
extern const char g_title[];
extern int g_tick;
unsigned char g_scratch[4096];

int cost_of(int cell) { return (cell * 7) & 31; }

void entry(void)
{
    void *output = GetStdHandle(0xfffffff5ul);
    unsigned long written = 0;
    int frame;
    WriteFile(output, g_title, 15, &written, 0);
    Sleep(0);
    for (frame = 0; frame < 4; ++frame) {
        g_tick += ai_dispatch(frame, frame, frame * 2) + ai_score_target(frame, frame + 1);
        g_tick += vehicle_tick(frame) + blit_sprite(frame, 8, 3) + draw_box(frame, 4, 1);
    }
    ExitProcess((unsigned int)g_tick);
}
"""

KERNEL_DEF = "LIBRARY KERNEL32.dll\nEXPORTS\n    GetStdHandle@4\n    WriteFile@20\n    ExitProcess@4\n    Sleep@4\n"


def run(command, cwd):
    result = subprocess.run([str(part) for part in command], cwd=cwd, capture_output=True, text=True, errors="replace")
    if result.returncode:
        sys.exit(f"FAILED {command}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def build(root, tools, out, rebuilt):
    out.mkdir(parents=True)
    objects = []
    for name, (suffix, _) in SOURCES.items():
        source = root / "src" / (name + suffix)
        object_path = out / (name + ".obj")
        # A rebuilt render unit at /Od gives a low score across a whole module.
        level = "/Od" if rebuilt and name == "render" else "/O2"
        language = "/TP" if suffix == ".cpp" else "/TC"
        defines = ["/DREBUILT"] if rebuilt else []
        run([tools / "cl", *COMMON, level, language, *defines, f"/Fo{object_path}", source], out)
        objects.append(object_path)
    definition = out / "kernel32a.def"
    definition.write_text(KERNEL_DEF, encoding="ascii")
    library = out / "kernel32a.lib"
    run([tools / "lib", "/nologo", "/machine:x86", f"/def:{definition}", f"/out:{library}"], out)
    run([tools / "link", *LINK_ARGS, f"/map:{out / 'harbor.map'}", f"/out:{out / 'harbor.exe'}", *objects, library], out)
    return objects


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True, help="directory to replace with the fixture")
    parser.add_argument("--tools", type=Path, default=Path(), help="directory holding x86 cl, lib and link")
    arguments = parser.parse_args()
    root = arguments.out.resolve()
    for child in ("src", "original", "rebuilt", "project"):
        shutil.rmtree(root / child, ignore_errors=True)
    (root / "src").mkdir(parents=True)
    SOURCES.update({"entry": (".c", ENTRY), "pathfind": (".c", pathfind()), "unit_ai": (".c", unit_ai()),
                    "render": (".c", render()), "vehicle": (".cpp", VEHICLE), "tables": (".c", TABLES)})
    for name, (suffix, text) in SOURCES.items():
        (root / "src" / (name + suffix)).write_text(text, encoding="ascii")
    objects = build(root, arguments.tools, root / "original", False)
    build(root, arguments.tools, root / "rebuilt", True)
    run([sys.executable, "-B", REPO / "tools" / "derive_ground_truth.py", "--image", root / "original" / "harbor.exe",
         "--map", root / "original" / "harbor.map", "--objects", *objects, "--out", root / "project", "--name", "Harbor"], root)
    print(f"Wrote {root}. Generate inputs.json with diffzilla link-inputs for the linked window.")


if __name__ == "__main__":
    main()
