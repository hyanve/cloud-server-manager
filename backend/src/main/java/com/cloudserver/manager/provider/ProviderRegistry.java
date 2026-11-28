package com.cloudserver.manager.provider;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

@Component
public class ProviderRegistry {

    private final Map<ProviderType, CloudProviderSpi> providers = new EnumMap<>(ProviderType.class);

    public ProviderRegistry(List<CloudProviderSpi> implementations) {
        for (CloudProviderSpi spi : implementations) {
            providers.put(spi.providerType(), spi);
        }
    }

    public CloudProviderSpi get(ProviderType type) {
        CloudProviderSpi spi = providers.get(type);
        if (spi == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "No provider registered for " + type);
        }
        return spi;
    }
}
