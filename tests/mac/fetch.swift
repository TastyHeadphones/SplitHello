// Opens an address as Mac apps do, following the Mac's proxy settings:
//   fetch <url> <text the page has to contain>
import Foundation

let settings = URLSessionConfiguration.ephemeral
settings.timeoutIntervalForRequest = 25
settings.timeoutIntervalForResource = 25
let done = DispatchSemaphore(value: 0)
var code: Int32 = 1
URLSession(configuration: settings).dataTask(with: URL(string: CommandLine.arguments[1])!) { data, response, error in
    let page = String(decoding: data ?? Data(), as: UTF8.self)
    if page.contains(CommandLine.arguments[2]) { code = 0 }
    print((response as? HTTPURLResponse)?.statusCode ?? 0, page.count, "characters", error?.localizedDescription ?? "")
    done.signal()
}.resume()
done.wait()
exit(code)
