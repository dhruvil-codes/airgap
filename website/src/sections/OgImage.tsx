export function OgImage() {
  return (
    <img
      id="og-image"
      src={`${import.meta.env.BASE_URL}og-orange.png`}
      width={1200}
      height={630}
      alt="airgap MCP: run anything, just not on your machine"
    />
  );
}
