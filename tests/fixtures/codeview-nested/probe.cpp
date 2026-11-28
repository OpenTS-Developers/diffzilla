// Synthetic VC5/VC6 debug-layout input. The object is inspected, never executed.
struct Inner { int count; char tag; };
union Choice { int integer; float real; };
struct Outer {
    char lead;
    Inner inner;
    Choice choice;
    Outer* pointer;
    char values[4];
};
extern "C" {
Outer nested_probe = {'L', {123, 'T'}, {17}, 0, {'a', 'b', 'c', 'd'}};
}
