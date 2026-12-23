import { Eye, EyeOff } from 'lucide-react';
import {
  forwardRef,
  useState,
  type InputHTMLAttributes,
  type LabelHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { cn } from '@/lib/utils';

const BASE_INPUT_CLASS =
  'flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  ({ className, type = 'text', autoComplete, ...props }, ref) => {
    const suppressAutofill = !autoComplete || autoComplete === 'off';
    return (
      <input
        ref={ref}
        type={type}
        autoComplete={autoComplete ?? 'off'}
        data-1p-ignore={suppressAutofill ? 'true' : undefined}
        data-lpignore={suppressAutofill ? 'true' : undefined}
        data-bwignore={suppressAutofill ? 'true' : undefined}
        className={cn(BASE_INPUT_CLASS, className)}
        {...props}
      />
    );
  },
);
Input.displayName = 'Input';

/**
 * SecretInput masks API tokens, keys, and non-login secrets using CSS (-webkit-text-security)
 * on a type="text" input so browser password managers (Chrome, Edge, Safari, 1Password, Bitwarden)
 * never treat configuration forms as login forms or autofill the panel username/password.
 */
export const SecretInput = forwardRef<
  HTMLInputElement,
  Omit<InputHTMLAttributes<HTMLInputElement>, 'type'>
>(({ className, disabled, ...props }, ref) => {
  const [revealed, setRevealed] = useState(false);

  return (
    <div className="relative">
      <input
        ref={ref}
        type="text"
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        data-form-type="other"
        data-1p-ignore="true"
        data-lpignore="true"
        data-bwignore="true"
        disabled={disabled}
        className={cn(BASE_INPUT_CLASS, 'pr-8', !revealed && 'secret-masked', className)}
        {...props}
      />
      <button
        type="button"
        tabIndex={-1}
        disabled={disabled}
        onClick={() => setRevealed((prev) => !prev)}
        className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors disabled:opacity-40"
        aria-label={revealed ? '隐藏内容' : '显示内容'}
        title={revealed ? '隐藏' : '显示'}
      >
        {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
      </button>
    </div>
  );
});
SecretInput.displayName = 'SecretInput';

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...props }, ref) => (
    <textarea
      ref={ref}
      autoComplete="off"
      className={cn(
        'flex min-h-[72px] w-full rounded-md border border-input bg-card px-2.5 py-2 text-xs text-foreground shadow-sm transition-colors placeholder:text-muted-foreground hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:bg-muted/60 disabled:text-muted-foreground disabled:opacity-70',
        className,
      )}
      {...props}
    />
  ),
);
Textarea.displayName = 'Textarea';

export const Label = forwardRef<HTMLLabelElement, LabelHTMLAttributes<HTMLLabelElement>>(
  ({ className, ...props }, ref) => (
    <label
      ref={ref}
      className={cn(
        'text-xs font-medium leading-none text-foreground peer-disabled:cursor-not-allowed peer-disabled:opacity-70',
        className,
      )}
      {...props}
    />
  ),
);
Label.displayName = 'Label';
