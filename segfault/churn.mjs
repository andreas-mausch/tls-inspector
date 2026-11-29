// Bug 1, minimal form: churn OpenSSL memory BIOs (allocate + free). No
// files, no certificates, no garbage collection involved. The number of
// native koffi->libcrypto calls is the trigger: on OpenSSL 3.0.x a crash
// (SIGSEGV in free(), exit 139) appears within ~1000 iterations,
// deterministically by ~5000. OpenSSL 3.5.x is unaffected even at 100000.
//
//   node churn.mjs [iterations]     default 5000
import koffi from 'koffi';

const crypto = koffi.load('libcrypto.so.3');
const BIO_s_mem = crypto.func('void *BIO_s_mem(void)');
const BIO_new = crypto.func('void *BIO_new(void *method)');
const BIO_free = crypto.func('int BIO_free(void *bio)');

const method = BIO_s_mem();
const iterations = Number(process.argv[2] || 5000);
for (let i = 0; i < iterations; i++) {
  const bio = BIO_new(method);
  BIO_free(bio);
}
process.stdout.write(`survived ${iterations} iterations\n`);
