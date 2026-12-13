/** Start the download of a file the API serves as an attachment
 *  (`Content-Disposition: attachment`): the page stays where it is. */
export function downloadFrom(path: string): void {
  const link = document.createElement("a");
  link.href = path;
  link.download = "";
  link.rel = "noopener";
  document.body.append(link);
  link.click();
  link.remove();
}
