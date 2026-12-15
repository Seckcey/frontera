#pragma once

#include <wrl/client.h>

namespace frontera::staff_web {

inline bool same_com_identity(IUnknown* first, IUnknown* second) {
    Microsoft::WRL::ComPtr<IUnknown> first_identity, second_identity;
    return first && second && SUCCEEDED(first->QueryInterface(IID_PPV_ARGS(&first_identity))) &&
        SUCCEEDED(second->QueryInterface(IID_PPV_ARGS(&second_identity))) && first_identity && second_identity &&
        first_identity.Get() == second_identity.Get();
}

} // namespace frontera::staff_web
