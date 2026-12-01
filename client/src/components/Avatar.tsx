export function Avatar({ label, tone = 'plum', size = 'regular' }: { label: string; tone?: string; size?: 'small' | 'regular' }) {
  return <div className={`avatar tone-${tone} avatar-${size}`} aria-hidden="true">{label.slice(0, 2).toUpperCase()}</div>;
}
