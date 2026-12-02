import type { ProviderType } from '../types/api';

export interface ProviderMeta {
  label: string;
  selectLabel: string;
  color: string;
}

const PROVIDER_META_MAP: Record<ProviderType, ProviderMeta> = {
  ph24: {
    label: 'ph24.io',
    selectLabel: 'ph24.io (ProHosting24)',
    color: 'purple',
  },
  aliyun_ecs: {
    label: '阿里云 ECS',
    selectLabel: '阿里云 ECS',
    color: 'orange',
  },
  gcp: {
    label: 'Google Cloud',
    selectLabel: 'Google Cloud (GCP)',
    color: 'blue',
  },
};

export const PROVIDER_SELECT_OPTIONS: Array<{ label: string; value: ProviderType }> = (
  Object.entries(PROVIDER_META_MAP) as Array<[ProviderType, ProviderMeta]>
).map(([value, meta]) => ({
  label: meta.selectLabel,
  value,
}));

export const PROVIDER_FILTER_OPTIONS: Array<{ label: string; value: ProviderType }> = (
  Object.entries(PROVIDER_META_MAP) as Array<[ProviderType, ProviderMeta]>
).map(([value, meta]) => ({
  label: meta.label,
  value,
}));

export function getProviderMeta(providerType: ProviderType): ProviderMeta {
  return PROVIDER_META_MAP[providerType] ?? {
    label: providerType,
    selectLabel: providerType,
    color: 'default',
  };
}

export function supportsProviderProxy(providerType: ProviderType): boolean {
  return providerType === 'ph24' || providerType === 'gcp';
}
