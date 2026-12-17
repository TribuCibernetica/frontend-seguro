export function Perfil({ bio }) {
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
