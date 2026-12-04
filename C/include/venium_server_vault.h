#pragma once

#include "vn_server_vault.h"

namespace venium {
namespace server_vault = ::vn::vault;
} // namespace venium

#define VENIUM_SRV_STR(item) VN_SRV_STR(item)
#define VENIUM_SRV_BLOB(item) VN_SRV_BLOB(item)
#define VENIUM_SRV_DATA(item, out_var) VN_SRV_DATA(item, out_var)
#define VENIUM_SRV_API(FnType, dll_item, fn_item) VN_SRV_API(FnType, dll_item, fn_item)
