import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';

export function getRiskTheme(riskLevel) {
  switch (riskLevel) {
    case 'HIGH RISK':
      return {
        label: 'HIGH RISK',
        badge: 'border-red-500/40 bg-red-500/15 text-red-400',
        text: 'text-red-400',
        bar: 'bg-red-500',
        border: 'border-red-500/30',
        glow: 'bg-red-500/10',
        Icon: ShieldAlert,
      };
    case 'MEDIUM RISK':
      return {
        label: 'MEDIUM RISK',
        badge: 'border-amber-500/40 bg-amber-500/15 text-amber-400',
        text: 'text-amber-400',
        bar: 'bg-amber-500',
        border: 'border-amber-500/30',
        glow: 'bg-amber-500/10',
        Icon: AlertTriangle,
      };
    default:
      return {
        label: 'LOW RISK',
        badge: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-400',
        text: 'text-emerald-400',
        bar: 'bg-emerald-500',
        border: 'border-emerald-500/30',
        glow: 'bg-emerald-500/10',
        Icon: ShieldCheck,
      };
  }
}

export default function RiskBadge({ level, label, size = 'sm' }) {
  const theme = getRiskTheme(level);
  const Icon = theme.Icon;
  const sizeClasses =
    size === 'lg' ? 'px-3.5 py-1.5 text-sm font-semibold' : 'px-2.5 py-1 text-xs font-semibold';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border tracking-wide ${theme.badge} ${sizeClasses}`}
    >
      <Icon className={size === 'lg' ? 'h-4 w-4' : 'h-3.5 w-3.5'} />
      {label || theme.label}
    </span>
  );
}
