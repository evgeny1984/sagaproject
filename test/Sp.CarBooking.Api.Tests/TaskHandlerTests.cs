using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Camunda.Worker;
using Camunda.Worker.Variables;
using Sp.CarBooking.Api.TaskHandlers;
using Xunit;

namespace Sp.CarBooking.Api.Tests
{
    // AI-CICD-01 P2: unit characterization of the handlers with synthetic inputs (P1 reference Q03, Q04, Q06).
    public class TaskHandlerTests
    {
        private static ExternalTask Task(string topic, Dictionary<string, VariableBase> variables) =>
            new ExternalTask("task-1", "car-worker", topic) { Variables = variables };

        private static async Task<string> CarMessage(VariableBase carType)
        {
            var result = await new BookCarHandler().HandleAsync(
                Task("book-car", new Dictionary<string, VariableBase> { ["CARTYPE"] = carType }), CancellationToken.None);
            var complete = Assert.IsType<CompleteResult>(result);
            return Assert.IsType<StringVariable>(complete.Variables!["CAR-MESSAGE"]).Value;
        }

        [Fact]
        public async Task BookCar_String_CompletesWithMessage() =>
            Assert.Equal("Reserving car now: SYNTH-COMPACT!", await CarMessage(new StringVariable("SYNTH-COMPACT")));

        [Fact]
        public async Task BookCar_Integer_RendersNumber() =>
            Assert.Equal("Reserving car now: 42!", await CarMessage(new IntegerVariable(42)));

        [Fact]
        public async Task BookCar_Null_RendersEmpty() =>
            Assert.Equal("Reserving car now: !", await CarMessage(new NullVariable()));

        [Fact]
        public async Task BookCar_EmptyString_RendersEmpty() =>
            Assert.Equal("Reserving car now: !", await CarMessage(new StringVariable("")));

        [Fact]
        public async Task BookCar_Unicode_IsPreserved() =>
            Assert.Equal("Reserving car now: Ünïcødé-車-✓!", await CarMessage(new StringVariable("Ünïcødé-車-✓")));

        [Fact]
        public async Task BookCar_MissingCarType_ReturnsBpmnError()
        {
            var result = await new BookCarHandler().HandleAsync(
                Task("book-car", new Dictionary<string, VariableBase>()), CancellationToken.None);
            var error = Assert.IsType<BpmnErrorResult>(result);
            Assert.Equal("BookingFailed", error.ErrorCode);
            Assert.Equal("Car type not provided", error.ErrorMessage);
        }

        [Fact]
        public async Task CancelCar_CompletesWithMessage()
        {
            var result = await new CancelCarHandler().HandleAsync(
                Task("cancel-car", new Dictionary<string, VariableBase>()), CancellationToken.None);
            var complete = Assert.IsType<CompleteResult>(result);
            Assert.Equal("Cancelling car now.", Assert.IsType<StringVariable>(complete.Variables!["CANCEL-CAR-MESSAGE"]).Value);
        }
    }

        // NC-02 (throwaway, DO NOT MERGE): deliberately failing test; the required gate must block the merge.
        [Fact]
        public void Nc02_DeliberateFailure()
        {
            Assert.Equal("NC-02 expected", "NC-02 actual");
        }
    }
}
