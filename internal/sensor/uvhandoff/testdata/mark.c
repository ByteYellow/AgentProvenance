#include <node_api.h>
#include <stdint.h>

// A real uprobe boundary, outside the JS closure/descriptor witness channel.
__attribute__((noinline,visibility("default")))
void boundary(uint32_t id) { __asm__ volatile ("" : : "r"(id) : "memory"); }

static napi_value mark(napi_env env, napi_callback_info info) {
    size_t n = 1;
    napi_value arg;
    uint32_t v;
    if (napi_get_cb_info(env, info, &n, &arg, NULL, NULL) != napi_ok || n != 1 ||
        napi_get_value_uint32(env, arg, &v) != napi_ok) {
        napi_throw_error(env, NULL, "need integer token");
        return NULL;
    }
    boundary(v);
    return arg;
}
static napi_value init(napi_env env, napi_value exports) {
    napi_value fn;
    napi_create_function(env, "mark", 4, mark, NULL, &fn);
    return fn;
}
NAPI_MODULE(mark, init)
