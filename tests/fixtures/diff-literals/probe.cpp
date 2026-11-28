// Freestanding literal observations. Compile and inspect; never execute.
float float_tenth(float x) { return x * 0.1f; }
float float_negative(float x) { return x * -1.25f; }
float float_pi(float x) { return x * 3.1415927f; }
float float_next(float x) { return x * 1.00000011920928955078125f; }
float float_min_normal(float x) { return x * 1.1754943508222875e-38f; }
float float_min_subnormal(float x) { return x * 1.401298464324817e-45f; }
float float_max(float x) { return x * 3.4028234e38f; }
double double_tenth(double x) { return x * 0.1; }
double double_negative(double x) { return x * -1.25; }
double double_pi(double x) { return x * 3.141592653589793; }
double double_next(double x) { return x * 1.0000000000000002220446049250313080847263336181640625; }
double double_min_normal(double x) { return x * 2.2250738585072014e-308; }
double double_min_subnormal(double x) { return x * 4.9406564584124654e-324; }
double double_max(double x) { return x * 1.7976931348623157e308; }
float negative_zero_float() { return -0.0f; }
double negative_zero_double() { return -0.0; }
const float named_float = 1.25f;
const double named_double = 1.25;
const float* named_float_address() { return &named_float; }
const double* named_double_address() { return &named_double; }
const char* embedded_narrow() { return "a\0b"; }
const unsigned short* embedded_wide() { return (const unsigned short*)L"a\0b"; }
const char* empty_narrow() { return ""; }
const unsigned short* empty_wide() { return (const unsigned short*)L""; }
