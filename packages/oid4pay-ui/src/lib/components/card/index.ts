import CardRoot from './Card.svelte';
import CardHeader from './CardHeader.svelte';
import CardTitle from './CardTitle.svelte';
import CardDescription from './CardDescription.svelte';
import CardContent from './CardContent.svelte';
import CardFooter from './CardFooter.svelte';

// Dual names: the bare part names (Card, CardHeader, ...) for direct imports,
// plus the `Card.Root` / `Card.Header` style aliases for namespaced use.
export { CardRoot as Root, CardRoot as Card };
export { CardHeader as Header, CardHeader };
export { CardTitle as Title, CardTitle };
export { CardDescription as Description, CardDescription };
export { CardContent as Content, CardContent };
export { CardFooter as Footer, CardFooter };
