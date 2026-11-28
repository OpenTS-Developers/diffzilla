#include "replicated.hpp"
extern "C" { volatile int replica_effects; }
#ifdef REPLICA_SINGLE
const double replica_scalar = 1.25;
const unsigned char replica_blob[8] = {'A', 0, 'B', 0, 0xff, 0, 0, 0};
const ReplicaPayload replica_payload(7);
#endif
extern "C" const double* scalar_home() { return &replica_scalar; }
extern "C" const unsigned char* blob_home() { return replica_blob; }
extern "C" const ReplicaPayload* payload_home() { return &replica_payload; }
extern "C" int read_home() { return replica_payload.read(); }
