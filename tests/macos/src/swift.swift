import Foundation

protocol Animal { var sound: String { get } }
struct Dog: Animal, Codable { let name: String; var sound: String { "woof" } }
enum Fail: Error { case bad(Int) }

func risky(_ n: Int) throws -> Int {
    if n > 2 { throw Fail.bad(n) }
    return n
}

// Type names and Codable keys come from Swift metadata at run time.
let d = Dog(name: "rex")
let json = String(data: try! JSONEncoder().encode(d), encoding: .utf8)!
print(String(describing: type(of: d)), d.sound, json)
do { _ = try risky(5) } catch { print("caught", error) }
let animals: [Animal] = [d]
print(animals.map { "\(type(of: $0))" }.joined(separator: ","))
