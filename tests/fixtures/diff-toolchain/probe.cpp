// Freestanding observation fixture for VC5/VC6. Compile and inspect, never run.
extern "C" void consume(void*);
extern "C" int __cdecl puts(const char*);
extern "C" void* __cdecl operator_new(unsigned int);

struct Base {
    virtual ~Base();
    virtual int value();
    int member;
};
Base::~Base() { consume(this); }
int Base::value() { return member; }
void delete_one(Base* p) { delete p; }
#ifdef PROBE_ARRAY_DELETE
void delete_many(Base* p) { delete [] p; }
Base* make_many() { return new Base[2]; }
#endif

struct Record { char tag; int count; double ratio; };
Record record = { 'R', 7, 0.125 };
const double named_ratio = 1.25;
const double* named_address() { return &named_ratio; }
double literal_ratio(double x) { return x * 1.25 + 0.1; }
float literal_float(float x) { return x * 1.25f + 0.1f; }
double negative_zero() { return -0.0; }
const char* string_text() { return "alpha"; }
const char* embedded_zero() { return "a\0b"; }
const unsigned short* wide_text() { return (const unsigned short*)L"alpha"; }

struct Constructed { Constructed(); ~Constructed(); int value; };
Constructed::Constructed() { value = 42; consume(this); }
Constructed::~Constructed() { consume(this); }
Constructed global_instance;
Constructed* static_instance() { static Constructed local; return &local; }

int seh_probe(int* p) {
    __try { return *p; }
    __except (1) { return -1; }
}

extern "C" __declspec(dllimport) int __stdcall Imported(int);
int imported_call(int x) { return Imported(x); }
int bss_value;
int data_value = 7;
int read_storage() { return bss_value + data_value; }
