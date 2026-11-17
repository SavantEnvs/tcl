/* Script evaluation in a fresh safe interpreter: parser, bytecode compiler, execution engine and
 * every built-in command a safe interp exposes (file/exec/socket/exit are hidden by
 * Tcl_MakeSafe). Input: the script. */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Tcl_Interp *interp = fz_new_safe_interp();
    Tcl_Size len;
    char *script = fz_utf(data, size, &len); /* TUTF-8, as tclsh/source decode a script */
    Tcl_EvalEx(interp, script, len, TCL_EVAL_GLOBAL);
    free(script);
    fz_flush_regexp_cache(interp);
    fz_free_safe_interp(interp);
    return 0;
}
