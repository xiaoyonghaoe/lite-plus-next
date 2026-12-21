interface SwitchProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel: string;
}

export function Switch({ checked, onChange, disabled = false, ariaLabel }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => {
        if (!disabled) {
          onChange(!checked);
        }
      }}
      className={`switch-track ${checked ? 'switch-on' : 'switch-off'} ${
        disabled ? 'opacity-50 cursor-not-allowed' : ''
      }`.trim()}
    >
      <span className="switch-thumb" />
    </button>
  );
}
