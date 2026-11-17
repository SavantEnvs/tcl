/* Expression parser/compiler (tclCompExpr.c, tclParse.c Tcl_ParseExpr) and arithmetic /
 * math functions (tclExecute.c, tclBasic.c, bignums) in a fresh safe interpreter.
 * Input: the expression. */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Tcl_Interp *interp = fz_new_safe_interp();
    Tcl_Size len;
    char *text = fz_utf(data, size, &len); /* TUTF-8, see fz_utf */
    Tcl_Obj *e = Tcl_NewStringObj(text, len), *res = NULL;
    Tcl_Parse parse;
    Tcl_IncrRefCount(e);
    if (Tcl_ParseExpr(interp, text, len, &parse) == TCL_OK)
        Tcl_FreeParse(&parse);
    free(text);
    Tcl_ResetResult(interp);
    if (Tcl_ExprObj(interp, e, &res) == TCL_OK && res) {
        Tcl_GetString(res);
        Tcl_DecrRefCount(res);
    }
    Tcl_DecrRefCount(e);
    fz_free_safe_interp(interp);
    return 0;
}
